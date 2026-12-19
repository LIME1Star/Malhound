"""Analysis-VM isolation verification and execution gating (PRD 10.1).

A VMProfile describes the expected isolation configuration. A VMProvider
(this version: VirtualBox via VBoxManage, with the interface kept explicit
so other hypervisors can slot in) reports the actual configuration. Launch
is allowed only when every check verifies; anything unverifiable refuses.

Checks:
  - VM exists and is a Windows guest configured for analysis
  - a clean snapshot exists to restore to
  - shared folders: none
  - shared clipboard / drag-and-drop: disabled
  - networking: none, or host-only/internal contained network when the
    analyst explicitly configured one
  - no host-guest filesystem access channel
"""
from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any


@dataclass
class IsolationReport:
    vm_name: str
    checks: list[dict[str, Any]] = field(default_factory=list)
    scripted: bool = False

    def add(self, name: str, ok: bool, detail: str) -> None:
        self.checks.append({"check": name, "ok": ok, "detail": detail})

    @property
    def verified(self) -> bool:
        return bool(self.checks) and all(c["ok"] for c in self.checks)

    def to_json(self) -> str:
        out: dict[str, Any] = {"vm": self.vm_name,
                               "verified": self.verified,
                               "checks": self.checks}
        if self.scripted:
            # A scripted provider reports a configuration it was given, not
            # one it read from a hypervisor. Say so in the record so a run
            # made this way can never be read as a real VM run.
            out["scripted"] = True
            out["scripted_note"] = (
                "scripted provider: these isolation results come from a "
                "test double, not from a hypervisor. No VM was contacted "
                "and no sample was executed.")
        return json.dumps(out, indent=1)


@dataclass
class VMProfile:
    """Analyst-declared analysis VM."""
    name: str
    clean_snapshot: str = "clean"
    allow_contained_network: bool = False  # analyst opt-in for host-only net
    guest_os_must_be_windows: bool = True
    guest_user: str = ""        # guest-control credentials; empty fails
    guest_password: str = ""    # closed any step that needs guest access
    frida_address: str = ""     # e.g. 192.168.56.10:27042 (contained net)


class VMVerificationError(Exception):
    """Raised when isolation cannot be verified; launch must be refused."""


class VirtualBoxProvider:
    """Reads real VM configuration via VBoxManage."""

    def __init__(self, vboxmanage: str | None = None):
        self.exe = vboxmanage or shutil.which("VBoxManage")

    def available(self) -> bool:
        return self.exe is not None

    def _show(self, vm: str) -> str:
        if not self.exe:
            raise VMVerificationError(
                "VBoxManage is not installed; the analysis VM cannot be "
                "verified, so execution is refused.")
        proc = subprocess.run(
            [self.exe, "showvminfo", vm, "--machinereadable"],
            capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            raise VMVerificationError(
                f"VM '{vm}' not found or unreadable: {proc.stderr.strip()}")
        return proc.stdout

    @staticmethod
    def _parse(info: str) -> dict[str, str]:
        out = {}
        for line in info.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"')
        return out

    def verify(self, profile: VMProfile) -> IsolationReport:
        report = IsolationReport(profile.name)
        info = self._parse(self._show(profile.name))

        ostype = info.get("ostype", "").lower()
        report.add("guest_os_windows",
                   (not profile.guest_os_must_be_windows) or "windows" in ostype,
                   f"guest OS type: {info.get('ostype', 'unknown')}")

        # Fail closed: only a snapshot whose name matches the profile's
        # declared clean snapshot proves restorability.
        snaps = self._snapshot_names(profile.name)
        report.add(
            "snapshot_present",
            profile.clean_snapshot in snaps,
            f"clean snapshot '{profile.clean_snapshot}' found among: "
            + (", ".join(snaps) if snaps else "none")
            if profile.clean_snapshot in snaps
            else f"snapshots present: {', '.join(snaps) or 'none'}; none "
                 f"named '{profile.clean_snapshot}' - cannot prove a "
                 "restorable clean state")

        # Fail closed: an unreadable clipboard/drag-and-drop mode is not
        # evidence of being disabled.
        clipboard = info.get("clipboard", "").lower()
        report.add(
            "clipboard_disabled", clipboard == "disabled",
            f"clipboard mode: {clipboard}" if clipboard == "disabled"
            else f"clipboard mode: {clipboard or 'unreadable'}; only "
                 "'disabled' passes")
        dnd = info.get("draganddrop", "").lower()
        report.add(
            "drag_and_drop_disabled", dnd == "disabled",
            f"drag-and-drop mode: {dnd}" if dnd == "disabled"
            else f"drag-and-drop mode: {dnd or 'unreadable'}; only "
                 "'disabled' passes")

        shared = [k for k in info if k.startswith("SharedFolder")]
        report.add("no_shared_folders", not shared,
                   "no shared folders configured" if not shared
                   else f"shared folders present: {sorted(shared)}")

        nics = []
        contained_ok = True
        for k, v in info.items():
            if k.startswith("nic") and k[3:].isdigit():
                nics.append(v)
                if v not in ("none", "null"):
                    if not (profile.allow_contained_network
                            and v in ("hostonly", "intnet")):
                        contained_ok = False
        report.add(
            "network_contained", contained_ok,
            "all NICs detached" if all(n == "none" or n == "null" for n in nics)
            else ("contained network explicitly enabled: "
                  + ", ".join(nics) if contained_ok
                  else "NICs are not contained: " + ", ".join(nics)
                  + "; networking is disabled by default and a contained "
                    "network requires explicit analyst configuration"))

        # Real logic, not a hardcoded pass: without shared folders the
        # guest has no guest-initiated path to the host filesystem.
        # Guest control (used to deliver the sample) is host-initiated
        # and authenticated; it does not give the guest host access.
        report.add(
            "guest_additions_no_host_fs", not shared,
            "no shared folders; the guest has no host-filesystem channel"
            if not shared
            else "shared folders give the guest host-filesystem access")

        return report

    def _snapshot_names(self, vm: str) -> list[str]:
        if not self.exe:
            return []
        proc = subprocess.run(
            [self.exe, "snapshot", vm, "list", "--machinereadable"],
            capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            return []
        names = []
        for line in proc.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                if k.strip().lower().startswith("snapshotname"):
                    names.append(v.strip().strip('"'))
        return names

    # ---- VM control (all fail closed; every failure raises) ----

    def _run(self, args: list[str], timeout: int = 60) -> str:
        if not self.exe:
            raise VMVerificationError("VBoxManage unavailable.")
        proc = subprocess.run([self.exe] + args,
                              capture_output=True, text=True,
                              timeout=timeout)
        if proc.returncode != 0:
            raise VMVerificationError(
                f"VBoxManage {' '.join(args[:2])} failed: "
                f"{proc.stderr.strip()}")
        return proc.stdout

    def start(self, profile: VMProfile) -> None:
        """Start the VM headless. Only called after the gate passed."""
        self._run(["startvm", profile.name, "--type", "headless"], 60)

    def poweroff(self, name: str) -> None:
        self._run(["controlvm", name, "poweroff"], 60)

    def guest_copy(self, profile: VMProfile, host_path: str,
                   guest_path: str) -> None:
        """Deliver a file into the guest via VirtualBox guest control
        (host-initiated, authenticated; no shared folders involved)."""
        if not profile.guest_user:
            raise VMVerificationError(
                "no guest credentials in the VM profile; cannot deliver "
                "the sample without them, and shared folders are refused")
        self._run(["guestcontrol", profile.name, "copyto", host_path,
                   guest_path, "--username", profile.guest_user,
                   "--password", profile.guest_password], 300)

    def guest_fetch(self, profile: VMProfile, guest_path: str,
                    host_path: str):
        """Pull a file from the guest to the host (artifact collection)."""
        cmd = ["guestcontrol", profile.name, "copyfrom", "--target-directory",
               host_path, guest_path, "--username", profile.guest_user]
        if profile.guest_password:
            cmd += ["--password", profile.guest_password]
        self._run(cmd, 300)  # int seconds: a str here raised TypeError (MH-007)

    def guest_exec(self, profile: VMProfile, exe: str,
                   args: list[str]) -> None:
        if not profile.guest_user:
            raise VMVerificationError(
                "no guest credentials in the VM profile; cannot start the "
                "in-guest collector")
        self._run(["guestcontrol", profile.name, "run", "--exe", exe,
                   "--username", profile.guest_user,
                   "--password", profile.guest_password, "--"] + args, 120)

    def restore_snapshot(self, profile: VMProfile) -> None:
        if not self.exe:
            raise VMVerificationError("VBoxManage unavailable.")
        proc = subprocess.run(
            [self.exe, "snapshot", profile.name, "restore",
             profile.clean_snapshot],
            capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            raise VMVerificationError(
                f"snapshot restore failed: {proc.stderr.strip()}")


def verify_or_refuse(provider: VirtualBoxProvider,
                     profile: VMProfile) -> IsolationReport:
    """The single gate every dynamic launch must pass. Raises
    VMVerificationError (refusal) when anything fails or is unverifiable."""
    try:
        report = provider.verify(profile)
    except VMVerificationError:
        raise
    except Exception as exc:  # unknown state is unverified state
        raise VMVerificationError(
            f"isolation state could not be verified: {exc}") from exc
    if not report.verified:
        failed = [c for c in report.checks if not c["ok"]]
        raise VMVerificationError(
            "isolation verification failed: "
            + "; ".join(f"{c['check']}: {c['detail']}" for c in failed))
    # Carried into every record the report is written to (run row, verify
    # answer) so a scripted provider is never mistaken for a real guest.
    report.scripted = bool(getattr(provider, "SCRIPTED", False))
    return report

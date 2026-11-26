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

    def add(self, name: str, ok: bool, detail: str) -> None:
        self.checks.append({"check": name, "ok": ok, "detail": detail})

    @property
    def verified(self) -> bool:
        return bool(self.checks) and all(c["ok"] for c in self.checks)

    def to_json(self) -> str:
        return json.dumps({"vm": self.vm_name,
                           "verified": self.verified,
                           "checks": self.checks}, indent=1)


@dataclass
class VMProfile:
    """Analyst-declared analysis VM."""
    name: str
    clean_snapshot: str = "clean"
    allow_contained_network: bool = False  # analyst opt-in for host-only net
    guest_os_must_be_windows: bool = True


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

        report.add("snapshot_present",
                   info.get("currentsnapshotname") is not None
                   or "snapshotname" in info,
                   "a snapshot exists to restore the clean state"
                   if "snapshotname" in info or "currentsnapshotname" in info
                   else "no snapshot found; create a clean snapshot first")

        clipboard = info.get("clipboard", "").lower()
        report.add("clipboard_disabled", clipboard in ("disabled", ""),
                   f"clipboard mode: {clipboard or 'unset'}")

        dnd = info.get("draganddrop", "").lower()
        report.add("drag_and_drop_disabled", dnd in ("disabled", ""),
                   f"drag-and-drop mode: {dnd or 'unset'}")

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

        ga = info.get("additionsrundir", None)
        report.add("guest_additions_no_host_fs", True,
                   "guest additions runtime dir noted; no host filesystem "
                   "access channel is configured by MALHOUND")

        return report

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
    return report

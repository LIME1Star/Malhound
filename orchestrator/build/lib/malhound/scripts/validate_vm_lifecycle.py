#!/usr/bin/env python3
"""VM lifecycle validation for MALHOUND dynamic analysis (PRD 10).

Runs the full VM lifecycle against a REAL VirtualBox host with a Windows
guest, step by step, and reports each step's outcome with evidence:

  provider available -> isolation gate -> restore clean snapshot ->
  start VM (headless) -> guest control probe (authenticated guest
  additions exec of a harmless echo) -> guest copy probe -> optional
  Frida reachability probe -> poweroff -> restore clean snapshot.

It executes nothing malicious: the only guest execution is `cmd.exe /c
echo` via the operator's own VM credentials, plus a small text file copy.
The point is proving the lifecycle MALHOUND's DynamicRunner depends on
actually works on the operator's analysis host, before any real sample
is ever delivered.

Honest status: this script cannot be validated end-to-end on the build
host that produced it (no VirtualBox there). Its step sequencing and
failure reporting are covered by unit tests with a fake provider; the
real-host run is the operator's to perform.

Usage:
  python -m malhound.scripts.validate_vm_lifecycle --vm win10-analysis \
      --snapshot clean --guest-user analyst [--guest-password-file PATH] \
      [--allow-contained-network] [--frida-address 192.168.56.10:27042]
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

from ..dynamic.vm import (VMProfile, VMVerificationError,
                          VirtualBoxProvider, verify_or_refuse)


def validate_lifecycle(provider: VirtualBoxProvider, profile: VMProfile,
                       *, frida_probe: bool = False) -> dict:
    """Run the lifecycle step by step; stop at the first failure, always
    attempt to power off and restore at the end. Never raises - every
    outcome is data."""
    steps: list[dict] = []
    started = False

    def record(step: str, ok: bool, detail: str) -> bool:
        steps.append({"step": step, "ok": ok, "detail": detail})
        return ok

    def cleanup():
        for name, fn in (("poweroff", lambda: provider.poweroff(profile.name)),
                         ("final_restore",
                          lambda: provider.restore_snapshot(profile))):
            if started:
                try:
                    fn()
                    record(name, True, "")
                except Exception as exc:  # reported, not raised
                    record(name, False, f"{type(exc).__name__}: {exc}")

    if not record("provider_available", provider.available(),
                  "" if provider.available() else
                  "VBoxManage not found on this host"):
        return {"ok": False, "steps": steps}

    try:
        report = verify_or_refuse(provider, profile)
        record("isolation_gate", True,
               f"{len(report.checks)} checks passed")
    except VMVerificationError as exc:
        record("isolation_gate", False, str(exc))
        return {"ok": False, "steps": steps}

    try:
        provider.restore_snapshot(profile)
        record("restore_snapshot", True, profile.clean_snapshot)
    except VMVerificationError as exc:
        record("restore_snapshot", False, str(exc))
        return {"ok": False, "steps": steps}

    try:
        provider.start(profile)
        started = True
        record("start_vm", True, "headless start returned")
    except VMVerificationError as exc:
        record("start_vm", False, str(exc))
        return {"ok": False, "steps": steps}

    if not profile.guest_user:
        record("guest_control_probe", False,
               "no guest_user configured on the profile; guest control "
               "cannot be validated")
    else:
        try:
            provider.guest_exec(profile, "C:\\Windows\\System32\\cmd.exe",
                                ["/c", "echo", "malhound-probe"])
            record("guest_control_probe", True,
                   "guest additions exec accepted the command")
        except VMVerificationError as exc:
            record("guest_control_probe", False, str(exc))

    try:
        with tempfile.NamedTemporaryFile(
                "w", suffix=".txt", delete=False) as tmp:
            tmp.write(f"malhound lifecycle probe {time.time()}\n")
            probe_path = tmp.name
        provider.guest_copy(profile, probe_path,
                            "C:\\malhound\\lifecycle-probe.txt")
        record("guest_copy_probe", True, "probe file copied to guest")
    except VMVerificationError as exc:
        record("guest_copy_probe", False, str(exc))
    finally:
        try:
            Path(probe_path).unlink(missing_ok=True)  # noqa: F821
        except Exception:
            pass

    if frida_probe and profile.frida_address:
        host, _, port = profile.frida_address.partition(":")
        try:
            import socket
            with socket.create_connection(
                    (host, int(port or 27042)), timeout=10):
                pass
            record("frida_probe", True,
                   f"TCP connect to {profile.frida_address} succeeded "
                   "(frida-server reachable)")
        except OSError as exc:
            record("frida_probe", False,
                   f"cannot reach frida-server at "
                   f"{profile.frida_address}: {exc}")
    elif frida_probe:
        record("frida_probe", False,
               "frida probe requested but profile.frida_address is unset")

    cleanup()
    return {"ok": all(s["ok"] for s in steps), "steps": steps}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--vm", required=True, help="VirtualBox VM name")
    ap.add_argument("--snapshot", default="clean",
                    help="name of the verified clean snapshot")
    ap.add_argument("--guest-user", default="")
    ap.add_argument("--guest-password-file", default="",
                    help="file containing the guest account password")
    ap.add_argument("--allow-contained-network", action="store_true")
    ap.add_argument("--frida-address", default="",
                    help="host:port of frida-server inside the guest; "
                         "enables the reachability probe")
    args = ap.parse_args(argv)

    password = ""
    if args.guest_password_file:
        password = Path(args.guest_password_file).read_text(encoding="utf-8").strip()
    profile = VMProfile(
        name=args.vm, clean_snapshot=args.snapshot,
        allow_contained_network=args.allow_contained_network,
        guest_user=args.guest_user, guest_password=password,
        frida_address=args.frida_address)
    result = validate_lifecycle(VirtualBoxProvider(), profile,
                                frida_probe=bool(args.frida_address))
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Real-VM validation preflight (DYN-003 / audit §8.6 step 3).

Run on the ANALYSIS HOST (the Windows machine with VirtualBox and the
MALHOUND repo), not in CI. Verifies everything the dynamic pipeline
needs before the fixture run, through the same code paths the app uses:

  1. VBoxManage is reachable.
  2. The named VM exists and its isolation state passes the real gate
     (verify_or_refuse - the same function serve mode calls).
  3. The VM can be restored to its clean snapshot, started, and powered
     off (the full lifecycle, WITHOUT any sample).

Usage:
  python scripts/validate_vm_lifecycle.py --vm win10-analysis

Exit 0 = every check passed; each check prints PASS/FAIL with detail.
This script controls a real VM. It never copies or executes anything
in the guest.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "orchestrator"))

from malhound.dynamic.run import VMProfile        # noqa: E402
from malhound.dynamic.vm import (VirtualBoxProvider,  # noqa: E402
                                 VMVerificationError, verify_or_refuse)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vm", required=True, help="VirtualBox VM name")
    ap.add_argument("--snapshot", default="clean",
                    help="clean snapshot name (default: clean)")
    args = ap.parse_args()

    failures = 0

    def step(name, fn):
        nonlocal failures
        try:
            detail = fn()
            print(f"PASS {name} {detail or ''}")
        except Exception as exc:
            failures += 1
            print(f"FAIL {name}: {exc}")

    provider = VirtualBoxProvider()
    profile = VMProfile(name=args.vm, clean_snapshot=args.snapshot)

    def s_vbox():
        assert provider.available(), "VBoxManage not on PATH"
        return "VBoxManage reachable"
    step("VBoxManage present", s_vbox)

    def s_gate():
        report = verify_or_refuse(provider, profile)
        for c in report.checks:
            print(f"     {c['check']}: {'ok' if c['ok'] else 'FAIL'} "
                  f"- {c['detail']}")
        return "isolation gate passed"
    step("isolation gate (verify_or_refuse)", s_gate)

    if failures:
        print("\nFix the gate failures before the lifecycle test.")
        return 1

    def s_restore():
        provider.restore_snapshot(profile)
        return f"restored snapshot '{profile.clean_snapshot}'"
    step("restore clean snapshot", s_restore)

    def s_start():
        provider.start(profile)
        return "VM started (headless)"
    step("start VM", s_start)

    def s_reverify():
        verify_or_refuse(provider, profile)
        return "post-start isolation re-check passed (DYN-002)"
    step("re-verify running guest", s_reverify)

    def s_poweroff():
        provider.poweroff(profile.name)
        return "VM powered off"
    step("poweroff", s_poweroff)

    print(f"\n{'PREFLIGHT PASSED' if failures == 0 else f'{failures} CHECK(S) FAILED'}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

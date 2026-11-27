#!/usr/bin/env python3
"""MALHOUND smoke test (P4).

Verifies an installed/frozen malhound-orchestrator end to end WITHOUT
executing any sample: parses a freshly built minimal PE through the real
pipeline and checks that findings land and job status is honest.

Usage:
  python scripts/smoke_test.py [path-to-malhound-orchestrator-binary]
  (defaults to `malhound-orchestrator` on PATH; pass the frozen binary
  produced by PyInstaller when testing a packaged build)

Exit code 0 = every step passed. Each step prints PASS/FAIL with detail.
Honest status: this script runs the orchestrator as a subprocess; it is
validated against the in-repo CLI here and is CI's job to run it against
the frozen Windows binary (see .github/workflows/windows-build.yml).
"""
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def call(binary: str, action: str, payload: dict, env: dict) -> dict:
    out = subprocess.run(
        [binary, "call", action, json.dumps(payload)],
        capture_output=True, text=True, env=env, timeout=300)
    if out.returncode != 0:
        raise RuntimeError(f"{action} exited {out.returncode}: {out.stderr[:400]}")
    return json.loads(out.stdout)


def make_min_pe(dest: Path) -> None:
    """A minimal but real PE32, built from scratch (no payload, .text is
    zeros with a single ret; nothing here is executable malware).
    Self-contained: the smoke test must not import the pytest suite -
    CI runs it where pytest is not installed. Mirrors the fixture in
    orchestrator/tests/test_orchestrator.py."""
    b = bytearray(0xA00)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", b, 0x84, 0x014C)
    struct.pack_into("<H", b, 0x86, 2)
    struct.pack_into("<H", b, 0x94, 224)
    struct.pack_into("<H", b, 0x96, 0x0102)
    o = 0x98
    struct.pack_into("<H", b, o, 0x10B)
    struct.pack_into("<I", b, o + 16, 0x1000)
    struct.pack_into("<I", b, o + 28, 0x400000)
    struct.pack_into("<I", b, o + 32, 0x1000)
    struct.pack_into("<I", b, o + 36, 0x200)
    struct.pack_into("<I", b, o + 56, 0x3000)
    struct.pack_into("<I", b, o + 60, 0x400)
    struct.pack_into("<H", b, o + 68, 3)
    struct.pack_into("<I", b, o + 92, 16)
    struct.pack_into("<I", b, o + 96 + 8, 0x2000)
    struct.pack_into("<I", b, o + 96 + 12, 40)
    s = 0x98 + 224
    b[s:s + 5] = b".text"
    struct.pack_into("<IIII", b, s + 8, 0x200, 0x1000, 0x200, 0x400)
    struct.pack_into("<I", b, s + 36, 0x60000020)
    b[s + 40:s + 46] = b".idata"
    struct.pack_into("<IIII", b, s + 48, 0x300, 0x2000, 0x300, 0x600)
    struct.pack_into("<I", b, s + 76, 0x40000040)
    b[0x400] = 0xC3
    struct.pack_into("<I", b, 0x600, 0x2100)
    struct.pack_into("<I", b, 0x60C, 0x2140)
    struct.pack_into("<I", b, 0x610, 0x2200)
    struct.pack_into("<I", b, 0x700, 0x2160)
    b[0x740:0x74C] = b"KERNEL32.dll"
    struct.pack_into("<I", b, 0x800, 0x2160)
    b[0x762:0x76D] = b"ExitProcess"
    dest.write_bytes(bytes(b))


def main() -> int:
    binary = sys.argv[1] if len(sys.argv) > 1 else "malhound-orchestrator"
    failures = 0

    def step(name, fn):
        nonlocal failures
        try:
            detail = fn()
            print(f"PASS {name} {detail or ''}")
        except Exception as exc:
            failures += 1
            print(f"FAIL {name}: {exc}")

    tmp = Path(tempfile.mkdtemp(prefix="mh-smoke-"))
    env = dict(os.environ, MALHOUND_DATA=str(tmp / "data"))
    pe = tmp / "smoke.exe"
    make_min_pe(pe)

    inv: dict = {}
    sid: dict = {}

    def s_version():
        out = subprocess.run([binary, "call", "list_investigations", "{}"],
                             capture_output=True, text=True, env=env,
                             timeout=60)
        assert out.returncode == 0, out.stderr[:300]
        return ""
    step("orchestrator starts", s_version)

    def s_inv():
        inv.update(call(binary, "create_investigation", {"name": "smoke"}, env))
        assert inv.get("id"), inv
        return f"investigation {inv['id']}"
    step("create_investigation", s_inv)

    def s_import():
        sid.update(call(binary, "import_sample",
                        {"investigation_id": inv["id"], "path": str(pe)}, env))
        assert sid.get("sample_id"), sid
        return f"sample {sid['sample_id']}"
    step("import_sample", s_import)

    def s_static():
        res = call(binary, "run_static_analysis",
                   {"sample_id": sid["sample_id"]}, env)
        assert res.get("status") == "static_complete", res
        return res["status"]
    step("run_static_analysis", s_static)

    def s_findings():
        rows = call(binary, "get_findings", {"sample_id": sid["sample_id"]}, env)
        stages = {f["stage"] for f in rows}
        assert {"structure", "imports", "strings", "entropy"} <= stages, stages
        return f"{len(rows)} findings"
    step("findings landed", s_findings)

    def s_jobs():
        rows = call(binary, "list_jobs", {}, env)
        static = [j for j in rows if j["kind"] == "static"]
        assert static and static[0]["status"] == "completed", rows
        return "job completed, not stuck pending"
    step("job status honest", s_jobs)

    def s_disasm():
        res = call(binary, "run_disassembly",
                   {"sample_id": sid["sample_id"]}, env)
        assert res.get("functions", 0) >= 1, res
        return f"{res['functions']} functions"
    step("run_disassembly", s_disasm)

    def s_rules():
        call(binary, "run_rules", {"sample_id": sid["sample_id"]}, env)
        rows = call(binary, "get_findings",
                    {"sample_id": sid["sample_id"], "stage": "rules"}, env)
        caps = [f for f in rows if f["kind"] == "capabilities"]
        assert caps, "no capabilities finding"
        loaded = caps[-1]["data"]["rules_loaded"]
        # MH-008: the packaged app shipped zero rules and nothing noticed.
        assert loaded > 0, "rules_loaded is 0: rules are not bundled"
        return f"{loaded} capability rules loaded"
    step("rules bundled and loaded", s_rules)

    print(f"\n{'SMOKE TEST PASSED' if failures == 0 else f'{failures} STEP(S) FAILED'}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

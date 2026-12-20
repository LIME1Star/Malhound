#!/usr/bin/env python3
"""MALHOUND smoke test (P4 / BLD-003).

Verifies an installed/frozen malhound-orchestrator end to end WITHOUT
executing any sample, through the same JSON-lines serve mode the Tauri
sidecar uses:
  create_investigation -> import_sample -> run_static_analysis (job) ->
  get_findings -> rules -> export_report, and a full dynamic run against
  the scripted fake VM (MALHOUND_SMOKE_FAKE_VM=1 -> dynamic/fakes.py,
  a test-only hook) that asserts runtime events were persisted (DYN-001:
  the pre-fix serve path lost every event).

Usage:
  python scripts/smoke_test.py [path-to-malhound-orchestrator-binary]
  (defaults to `malhound-orchestrator` on PATH; pass the frozen binary
  produced by PyInstaller when testing a packaged build)

Exit code 0 = every step passed. Each step prints PASS/FAIL with detail.
The fake provider/collector only engage with MALHOUND_SMOKE_FAKE_VM=1;
this script sets it, and the frozen binary's real deployments never do.
"""
from __future__ import annotations

import json
import os
import queue
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


class Serve:
    """One serve-mode subprocess: JSON-lines requests by id, responses
    collected on a reader thread."""

    def __init__(self, binary: str, env: dict):
        self.proc = subprocess.Popen(
            [binary, "serve"], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=env)
        self.responses: dict[int, dict] = {}
        self.cond = threading.Condition()
        self.next_id = 0
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            with self.cond:
                self.responses[msg.get("id")] = msg
                self.cond.notify_all()

    def call(self, action: str, payload: dict, timeout: float = 120) -> dict:
        self.next_id += 1
        msg_id = self.next_id
        self.proc.stdin.write(json.dumps(
            {"id": msg_id, "action": action, "payload": payload}) + "\n")
        self.proc.stdin.flush()
        deadline = time.time() + timeout
        with self.cond:
            while msg_id not in self.responses:
                left = deadline - time.time()
                if left <= 0:
                    raise RuntimeError(f"{action}: no response in {timeout}s")
                self.cond.wait(left)
            msg = self.responses.pop(msg_id)
        if not msg.get("ok"):
            raise RuntimeError(f"{action} failed: {msg.get('error')}")
        return msg["result"]

    def wait_job(self, kind: str, timeout: float = 180) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            jobs = self.call("list_jobs", {})
            mine = [j for j in jobs if j["kind"] == kind]
            if mine and mine[-1]["status"] in ("completed", "failed",
                                               "canceled", "interrupted"):
                if mine[-1]["status"] != "completed":
                    raise RuntimeError(f"{kind} job ended "
                                       f"{mine[-1]['status']}: "
                                       f"{mine[-1].get('detail')}")
                return mine[-1]
            time.sleep(0.5)
        raise RuntimeError(f"{kind} job did not finish in {timeout}s")

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()


def one_shot(binary: str, action: str, payload: dict, env: dict) -> dict:
    out = subprocess.run(
        [binary, "call", action, json.dumps(payload)],
        capture_output=True, text=True, env=env, timeout=120)
    if out.returncode != 0:
        raise RuntimeError(f"{action} exited {out.returncode}: "
                           f"{out.stderr[:400]}")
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
    env = dict(os.environ, MALHOUND_DATA=str(tmp / "data"),
               MALHOUND_SMOKE_FAKE_VM="1")
    pe = tmp / "smoke.exe"
    make_min_pe(pe)

    serve = Serve(binary, env)
    try:
        inv: dict = {}
        sid: int = 0

        def s_inv():
            inv.update(serve.call("create_investigation",
                                  {"name": "smoke"}))
            assert inv.get("id"), inv
            return f"investigation {inv['id']}"
        step("serve mode: create_investigation", s_inv)

        def s_import():
            nonlocal sid
            res = serve.call("import_sample",
                             {"investigation_id": inv["id"],
                              "path": str(pe)})
            sid = res["sample_id"]
            assert sid, res
            return f"sample {sid}"
        step("import_sample", s_import)

        def s_static():
            res = serve.call("run_static_analysis", {"sample_id": sid})
            assert res.get("job_id"), res
            serve.wait_job("static")
            return "static job completed"
        step("run_static_analysis as cancellable job", s_static)

        def s_findings():
            rows = serve.call("get_findings", {"sample_id": sid})
            stages = {f["stage"] for f in rows}
            assert {"structure", "imports", "strings", "entropy"} <= stages,                 stages
            return f"{len(rows)} findings across {len(stages)} stages"
        step("findings landed", s_findings)

        def s_rules():
            serve.call("run_rules", {"sample_id": sid})
            serve.wait_job("rules")
            rows = serve.call("get_findings",
                              {"sample_id": sid, "stage": "rules"})
            caps = [f for f in rows if f["kind"] == "capabilities"]
            assert caps, "no capabilities finding"
            loaded = caps[-1]["data"]["rules_loaded"]
            # MH-008: the packaged app shipped zero rules and nothing noticed.
            assert loaded > 0, "rules_loaded is 0: rules are not bundled"
            return f"{loaded} capability rules loaded"
        step("rules bundled and loaded", s_rules)

        run: dict = {}

        def s_dyn():
            run.update(serve.call("request_dynamic_run",
                                  {"sample_id": sid,
                                   "vm_name": "smoke-win10"}))
            assert run.get("status") == "running", run
            return (f"run {run['run_id']} running against the scripted "
                    "fake VM (isolation report attached)")
        step("dynamic run through serve (fake VM)", s_dyn)

        def s_events():
            rows = serve.call("timeline", {"run_id": run["run_id"]})
            # DYN-001 / BLD-003: the pre-fix path persisted zero events.
            assert len(rows) >= 3, f"only {len(rows)} runtime events"
            cats = {r["category"] for r in rows}
            assert {"file", "registry", "network"} <= cats, cats
            return f"{len(rows)} runtime events persisted: {sorted(cats)}"
        step("runtime events persisted", s_events)

        def s_stop():
            serve.call("stop_dynamic_run", {"run_id": run["run_id"]})
            return "collector stopped, run closed"
        step("stop_dynamic_run", s_stop)

        def s_export():
            dest = tmp / "report.json"
            serve.call("export_report",
                       {"investigation_id": inv["id"], "dest": str(dest),
                        "format": "json"})
            text = dest.read_text(encoding="utf-8")
            assert dest.stat().st_size > 100, "report too small"
            json.loads(text)
            return f"{dest.stat().st_size} bytes"
        step("export_report writes a real file", s_export)

        def s_oneshot_refusal():
            res = one_shot(binary, "request_dynamic_run",
                           {"sample_id": sid, "vm_name": "smoke-win10"},
                           env)
            assert res.get("status") == "refused"
            assert res.get("reason") == "one_shot_cannot_own_run", res
            return "one-shot mode refuses to own a run (DYN-001)"
        step("one-shot dynamic run refused with a reason", s_oneshot_refusal)
    finally:
        serve.close()

    print(f"\n{'SMOKE TEST PASSED' if failures == 0 else f'{failures} STEP(S) FAILED'}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Run MALHOUND's own static pipeline over a benign fixture, headless.

This is the product's real path, not a test harness: the same Store, the same
stage recorder and the same CFG/label/pseudo-C jobs the GUI calls. The sample
is only ever read as bytes; nothing is executed.

Usage:
    run_static_report.py --sample FILE --data DIR [--investigation NAME]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "orchestrator"))


class _Ctx:
    """A serve-mode context: one shared store for every action, the same
    way the GUI drives the pipeline."""

    def __init__(self, store) -> None:
        self.store = store


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", required=True)
    ap.add_argument("--data", required=True)
    ap.add_argument("--investigation", default="benign corpus")
    args = ap.parse_args()

    from malhound.audit import audit_investigation
    from malhound.cli import dispatch
    from malhound.db import Store
    from malhound.samples import import_sample

    store = Store(Path(args.data))
    inv = store.create_investigation(args.investigation)
    sid = import_sample(store, inv, Path(args.sample))
    ctx = _Ctx(store)
    out = {}
    # 1. static stages (structure, imports, strings, iocs, entropy, decode)
    out["static"] = dispatch("run_static_analysis",
                             {"sample_id": sid}, _serve=ctx)
    # 2. recursive CFG + graph labels
    out["cfg"] = dispatch("run_recursive_disasm",
                          {"sample_id": sid}, _serve=ctx)
    # 3. linear-sweep listing (the pseudo-C lifter reads it)
    out["listing"] = dispatch("run_disassembly",
                              {"sample_id": sid}, _serve=ctx)
    # 4. pseudo-C
    out["pseudoc"] = dispatch("run_pseudoc", {"sample_id": sid}, _serve=ctx)
    # 5. rules
    out["rules"] = dispatch("run_rules", {"sample_id": sid}, _serve=ctx)
    # 4. the audit's own view of what ran
    aud = audit_investigation(store, inv)
    out["coverage"] = aud["samples"][0]["coverage"]
    out["sample_id"] = sid
    out["investigation_id"] = inv
    store.close()
    pc = out.get("pseudoc") or {}
    out["pseudoc"] = {"stage": pc.get("stage"),
                      "functions": len(pc.get("pseudocode") or {}),
                      "limitations": pc.get("limitations")}
    print(json.dumps(out, indent=1, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

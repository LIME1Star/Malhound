#!/usr/bin/env python3
"""Run MALHOUND's own static pipeline over one sample, headless.

This is the product's real path, not a test harness: the same Store, the same
stage recorder and the same CFG/label/pseudo-C/rules jobs the GUI calls. The
sample is only ever read as bytes; nothing is executed.

Stages can be run one at a time against the same data directory, which
matters for a large binary where the recursive pass needs its own budget:

    run_static_report.py --sample X --data DIR --stage static
    run_static_report.py --sample X --data DIR --stage cfg
    run_static_report.py --sample X --data DIR --stage listing,pseudoc,rules
    run_static_report.py --sample X --data DIR --stage report
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "orchestrator"))

STAGE_ACTIONS = {
    "static": "run_static_analysis",
    "cfg": "run_recursive_disasm",
    "listing": "run_disassembly",
    "pseudoc": "run_pseudoc",
    "rules": "run_rules",
}


class _Ctx:
    """A serve-mode context: one shared store for every action, the same
    way the GUI drives the pipeline."""

    def __init__(self, store) -> None:
        self.store = store


def _open(args):
    from malhound.db import Store
    from malhound.samples import DuplicateSampleError, import_sample

    store = Store(Path(args.data))
    invs = store.list_investigations()
    if invs:
        inv = invs[0]["id"]
    else:
        inv = store.create_investigation(args.investigation)
    samples = store.list_samples(inv)
    if samples:
        sid = samples[0]["id"]
    else:
        sid = import_sample(store, inv, Path(args.sample))
    return store, inv, sid


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", required=True)
    ap.add_argument("--data", required=True)
    ap.add_argument("--investigation", default="external sample")
    ap.add_argument("--stage", default="static,cfg,listing,pseudoc,rules",
                    help="comma-separated: static,cfg,listing,pseudoc,rules,"
                         "report")
    args = ap.parse_args()

    from malhound.cli import dispatch

    store, inv, sid = _open(args)
    ctx = _Ctx(store)
    out: dict = {"sample_id": sid, "investigation_id": inv}
    for stage in [s.strip() for s in args.stage.split(",") if s.strip()]:
        if stage == "report":
            from malhound.report.report import render_html
            path = Path(args.data) / "report.html"
            render_html(store, inv, str(path))
            out["report"] = str(path)
            continue
        action = STAGE_ACTIONS.get(stage)
        if action is None:
            raise SystemExit(f"unknown stage {stage!r}")
        res = dispatch(action, {"sample_id": sid}, _serve=ctx)
        if stage == "pseudoc" and isinstance(res, dict):
            res = {"stage": res.get("stage"),
                   "functions": len(res.get("pseudocode") or {}),
                   "available": res.get("available")}
        if stage == "rules" and isinstance(res, dict):
            res = {k: (len(v) if isinstance(v, list) else v)
                   for k, v in res.items()}
        out[stage] = res

    if "report" not in out:
        from malhound.audit import audit_investigation
        out["stages"] = {c["stage"]: c["state"]
                         for c in audit_investigation(store, inv)
                         ["samples"][0]["coverage"]}
    store.close()
    print(json.dumps(out, indent=1, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

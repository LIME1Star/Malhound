#!/usr/bin/env python3
"""Recompute the graph labels of an existing CFG artifact.

The cfg artifact stores blocks, edges, functions and the `semantics` that
were computed when it was produced. Re-running the labeller over the same
CFG is useful when the label rules change: the disassembly does not have to
be repeated, and two label policies can be compared on identical input.

Usage:
    relabel_cfg.py --cfg sample-1-cfg.json --sample sample.bin [--out PATH]

Honours MH_LABEL_PRECEDENCE (structural | call); see graphsem._call_first.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "orchestrator"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cfg", required=True)
    ap.add_argument("--sample", required=True,
                    help="the sample bytes the CFG was built from")
    ap.add_argument("--out", help="write here instead of in place")
    args = ap.parse_args()

    from malhound.core import parse_pe
    from malhound.graphsem import annotate

    cfg = json.loads(Path(args.cfg).read_text(encoding="utf-8"))
    raw = Path(args.sample).read_bytes()
    blocks = cfg["blocks"]
    edges = cfg["edges"]
    functions = cfg["functions"]
    if not blocks:
        print("no blocks: nothing to label")
        return 1
    cfg["semantics"] = annotate(raw, parse_pe(raw).structure, blocks, edges,
                                functions)
    out = args.out or args.cfg
    Path(out).write_text(json.dumps(cfg), encoding="utf-8")
    st = cfg["semantics"]["stats"]
    print(f"{out}: {len(cfg['semantics']['blocks'])} blocks labelled, "
          f"{st['calls_unresolved']} unresolved calls, "
          f"{st.get('blocks_with_unresolved_calls', 0)} blocks with one")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

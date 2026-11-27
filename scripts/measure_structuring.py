#!/usr/bin/env python3
"""Measure pseudo-C structuring on a sample's CFG artifact.

Usage: measure_structuring.py [cfg.json ...]   (default: the fixture data)
Reports, per file and in total:
  thunks        single-block functions that only `jmp [IAT]` (nothing to structure)
  full          every branch inside a structured construct (no asm branch, no goto)
  goto_only     no asm branch left, but some branches are explicit gotos
                (readable, NOT structured: reported separately on purpose)
  partial       some constructs structured, some branches left as asm
  none          branches present, nothing structured
Measured numbers only; nothing is asserted.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "orchestrator"))
from malhound.pseudoc import structure_function  # noqa: E402

CONSTRUCT = re.compile(r"^\s*(if \(|while \(|do \{|for \(|switch \()", re.M)
LEFT = re.compile(r"/\* asm: j")
GOTO = re.compile(r"\bgoto loc_")


def measure(path):
    a = json.load(open(path))
    bmap = {b["start"]: b for b in a["blocks"]}
    res = {"thunks": 0, "full": 0, "partial": 0, "none": 0, "total": 0,
           "cond_heads": 0, "cond_left": 0}
    for f in a["functions"]:
        res["total"] += 1
        t = structure_function(f["va"], f["blocks"], a["blocks"], a["edges"],
                               a.get("jump_tables"))
        body = t.split("\n", 4)[-1]
        left = len(LEFT.findall(body))
        built = len(CONSTRUCT.findall(body))
        if len(f["blocks"]) == 1 and left == 1 and built == 0:
            ins = bmap[f["blocks"][0]]["instructions"]
            if len(ins) == 1 and ins[0]["mnemonic"] == "jmp":
                res["thunks"] += 1
                continue
        gotos = len(GOTO.findall(body))
        res["goto_branches"] = res.get("goto_branches", 0) + gotos
        if left == 0 and gotos == 0:
            res["full"] += 1
        elif left == 0:
            res["goto_only"] = res.get("goto_only", 0) + 1
        elif built:
            res["partial"] += 1
        else:
            res["none"] += 1
        res["cond_heads"] += built + len(re.findall(r"/\* asm: j(?!mp)", body))
        res["cond_left"] += len(re.findall(r"/\* asm: j(?!mp)", body))
    real = res["total"] - res["thunks"]
    res["real_functions"] = real
    res["full_pct_of_real"] = round(100 * res["full"] / real, 1) if real else 0
    return res


if __name__ == "__main__":
    paths = sys.argv[1:] or ["/tmp/mh-sample3/data/artifacts/sample-1-cfg.json"]
    for p in paths:
        print(p, json.dumps(measure(p)))

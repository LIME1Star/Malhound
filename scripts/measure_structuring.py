#!/usr/bin/env python3
"""Measure pseudo-C structuring on CFG artifacts (strict definition in
malhound.baseline.structuring_stats).

Usage: measure_structuring.py [cfg.json ...]   (default: the fixture data)
Prints one JSON object per file. Measured numbers only; nothing asserted.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "orchestrator"))
from malhound.baseline import structuring_stats  # noqa: E402

if __name__ == "__main__":
    paths = sys.argv[1:] or ["/tmp/mh-sample3/data/artifacts/sample-1-cfg.json"]
    for p in paths:
        print(p, json.dumps(structuring_stats(json.load(open(p)))))

"""Multi-run differential (review P8).

Compares two dynamic runs by their recorded event timelines: which
(category, operation) behaviors appear in both, in only one, and how
their argument values differ. The diff is descriptive, not a verdict:
event volume and timing legitimately vary between runs, and a behavior
absent from one run is not proof the sample lacks it (timing, sandbox
evasion, collector coverage). The result says exactly that.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from ..db import Store

_ARG_CAP = 50  # per (category, operation) pair, per side


def _profile(store: Store, run_id: int
             ) -> tuple[Counter, dict[tuple, set]]:
    rows = store.db.execute(
        "SELECT category, operation, args FROM runtime_events"
        " WHERE run_id=?", (run_id,)).fetchall()
    counts: Counter = Counter()
    args: dict[tuple, set] = defaultdict(set)
    for r in rows:
        key = (r["category"], r["operation"])
        counts[key] += 1
        if r["args"] and r["args"] != "{}":
            args[key].add(r["args"])
    return counts, args


def diff_runs(store: Store, run_a: int, run_b: int) -> dict[str, Any]:
    rows = store.db.execute(
        "SELECT id, sample_id, status FROM analysis_runs WHERE id IN (?, ?)",
        (run_a, run_b)).fetchall()
    found = {r["id"]: r for r in rows}
    missing = [r for r in (run_a, run_b) if r not in found]
    if missing:
        raise KeyError(f"no such run(s): {missing}")

    counts_a, args_a = _profile(store, run_a)
    counts_b, args_b = _profile(store, run_b)

    def entry(key):
        cat, op = key
        return {"category": cat, "operation": op,
                "count_a": counts_a.get(key, 0),
                "count_b": counts_b.get(key, 0)}

    common_keys = sorted(set(counts_a) & set(counts_b))
    only_a = sorted(set(counts_a) - set(counts_b))
    only_b = sorted(set(counts_b) - set(counts_a))

    arg_diffs = []
    for key in common_keys:
        va, vb = args_a.get(key, set()), args_b.get(key, set())
        oa, ob = sorted(va - vb), sorted(vb - va)
        if oa or ob:
            arg_diffs.append({
                "category": key[0], "operation": key[1],
                "args_only_a": oa[:_ARG_CAP],
                "args_only_a_truncated": len(oa) > _ARG_CAP,
                "args_only_b": ob[:_ARG_CAP],
                "args_only_b_truncated": len(ob) > _ARG_CAP})

    result = {
        "run_a": run_a, "run_b": run_b,
        "sample_a": found[run_a]["sample_id"],
        "sample_b": found[run_b]["sample_id"],
        "same_sample": found[run_a]["sample_id"] == found[run_b]["sample_id"],
        "events_a": sum(counts_a.values()),
        "events_b": sum(counts_b.values()),
        "common": [entry(k) for k in common_keys],
        "only_a": [entry(k) for k in only_a],
        "only_b": [entry(k) for k in only_b],
        "arg_diffs": arg_diffs,
        "limitations": [
            "descriptive diff of recorded events only; a behavior absent "
            "from one run is not proof the sample lacks it (timing, "
            "evasion, collector coverage)",
            "event counts legitimately vary between runs; count deltas "
            "are not findings on their own",
            "argument comparison is exact-string; reordered or "
            "re-encoded arguments count as different",
        ],
    }

    for rid in (run_a, run_b):
        store.add_finding(found[rid]["sample_id"], "dynamic", "run_diff",
                          result | {"recorded_for_run": rid})
    return result

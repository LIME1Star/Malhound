"""A selective call-graph view: the part of the graph worth drawing.

A whole-binary CFG is not a picture anyone reads. 186,369 blocks drawn at
once is not a graph, it is noise, and it is also 184 MB of JSON. So the
viewer is handed a *selection*: one function, the functions that call it,
the functions it calls, out to a small depth, with a node cap. The selection
is computed here, on the server, from the full artifact - the artifact
itself is unchanged.

Every selection states what it left out, in counts, so a partial view can
never be read as the whole graph. Nothing is dropped quietly: the omission
counts travel with the nodes.
"""
from __future__ import annotations

from typing import Any

MAX_DEPTH = 4
NODE_CAP = 12
LEAF_CAP = 12


def _index(cfg: dict[str, Any]) -> tuple[dict[str, str], set[str]]:
    """block start -> owning function, and the set of function entries."""
    fn_of: dict[str, str] = {}
    for f in cfg.get("functions") or []:
        for b in f.get("blocks") or []:
            fn_of.setdefault(b, f["va"])
    return fn_of, {f["va"] for f in cfg.get("functions") or []}


def _calls(cfg: dict[str, Any]) -> tuple[dict[str, list[str]],
                                         dict[str, list[str]],
                                         dict[str, int]]:
    """Function-level call edges, plus per-function unresolved call counts."""
    fn_of, entries = _index(cfg)
    callees: dict[str, list[str]] = {va: [] for va in entries}
    callers: dict[str, list[str]] = {va: [] for va in entries}
    unresolved: dict[str, int] = {}
    seen: set[str] = set()
    for e in cfg.get("edges") or []:
        if e.get("type") != "call":
            continue
        src = fn_of.get(e.get("from"))
        if not src:
            continue
        dst = e.get("to")
        if dst == "0x-1":
            unresolved[src] = unresolved.get(src, 0) + 1
            continue
        if dst not in entries:
            continue
        key = src + ">" + dst
        if key in seen:
            continue
        seen.add(key)
        callees[src].append(dst)
        callers[dst].append(src)
    return callees, callers, unresolved


API_NAMES_PER_FUNCTION = 8


def _derive(node_blocks: list[str], labels: dict[str, Any]) -> dict[str, Any]:
    """What this function itself shows, from its own block labels.

    Only facts the analyzer already recorded: block counts, decision and loop
    heads, and the APIs its own blocks call. Nothing is inferred here that
    was not in the artifact.
    """
    decisions = loops = returns = 0
    apis: dict[str, list[str]] = {}
    confidence = "inferred"
    seen: set[str] = set()
    for start in node_blocks:
        lab = labels.get(start) or {}
        if lab.get("is_decision"):
            decisions += 1
        if lab.get("is_loop_head"):
            loops += 1
        if lab.get("ends_with_return"):
            returns += 1
        for beh in lab.get("behaviors") or []:
            api = beh.get("api")
            if not api:
                continue
            if beh.get("confidence") == "observed":
                confidence = "observed"
            key = beh.get("category") or beh.get("dll") or "api"
            bucket = apis.setdefault(key, [])
            if api not in bucket and len(bucket) < API_NAMES_PER_FUNCTION:
                bucket.append(api)
            seen.add(api)
    parts = [f"{len(node_blocks)} blocks"]
    if decisions:
        parts.append(f"{decisions} decision{'s' if decisions != 1 else ''}")
    if loops:
        parts.append(f"{loops} loop{'s' if loops != 1 else ''}")
    if seen:
        names = ", ".join(sorted(seen)[:3])
        more = len(seen) - 3
        parts.append(f"calls {names}" + (f" +{more} more" if more > 0 else ""))
    return {"summary": "; ".join(parts), "categories": sorted(apis),
            "apis": apis, "confidence": confidence}


def select_view(cfg: dict[str, Any], focus: str | None = None,
                depth: int = 2, node_cap: int = NODE_CAP,
                direction: str = "both") -> dict[str, Any]:
    """A bounded, self-describing view of the call graph around `focus`."""
    functions = cfg.get("functions") or []
    if not functions:
        return {"available": False,
                "note": "no functions in this artifact; run recursive disasm"}
    entries = [f["va"] for f in functions]
    by_va = {f["va"]: f for f in functions}
    focus = focus or entries[0]
    if focus not in by_va:
        return {"available": False,
                "note": f"{focus} is not a function entry in this artifact"}
    depth = max(0, min(int(depth), MAX_DEPTH))
    node_cap = max(1, min(int(node_cap), 200))

    callees, callers, unresolved = _calls(cfg)
    semantics = cfg.get("semantics") or {}
    sem = semantics.get("functions") or {}
    block_labels = semantics.get("blocks") or {}

    # Breadth-first over the chosen direction, nearest first, so the cap
    # keeps the closest functions rather than an arbitrary slice.
    order: list[str] = [focus]
    seen = {focus}
    frontier = [focus]
    for _ in range(depth):
        nxt: list[str] = []
        for va in frontier:
            hood: list[str] = []
            if direction in ("both", "out"):
                hood.extend(callees.get(va, []))
            if direction in ("both", "in"):
                hood.extend(callers.get(va, []))
            for other in hood:
                if other in seen:
                    continue
                seen.add(other)
                nxt.append(other)
        order.extend(nxt)
        frontier = nxt
        if len(order) >= node_cap:
            break
    shown = order[:node_cap]
    shown_set = set(shown)

    nodes = []
    for va in shown:
        f = by_va[va]
        own_blocks = f.get("blocks") or []
        derived = _derive(own_blocks, block_labels)
        s = sem.get(va) or {}
        nodes.append({
            "va": va,
            "blocks": len(own_blocks),
            "summary": s.get("summary") or derived["summary"],
            "categories": s.get("categories") or derived["categories"],
            "apis": s.get("apis") or derived["apis"],
            "confidence": s.get("confidence") or derived["confidence"],
            "unresolved_calls": unresolved.get(va, 0),
        })
    edges = []
    for va in shown:
        for dst in callees.get(va, []):
            if dst in shown_set:
                edges.append({"from": va, "to": dst, "type": "call"})

    # What the selection left out, counted rather than implied.
    hidden_callees = sum(1 for va in shown
                         for dst in callees.get(va, []) if dst not in shown_set)
    hidden_callers = sum(1 for va in shown
                         for src in callers.get(va, []) if src not in shown_set)
    reachable = len(seen)
    total = len(functions)
    return {
        "available": True,
        "focus": focus,
        "depth": depth,
        "direction": direction,
        "nodes": nodes,
        "edges": edges,
        "totals": {
            "functions_in_artifact": total,
            "functions_in_view": len(nodes),
            "functions_reachable_within_depth": reachable,
            "not_reachable_within_depth": total - reachable,
            "callees_outside_view": hidden_callees,
            "callers_outside_view": hidden_callers,
            "node_cap": node_cap,
        },
        "criteria": (
            f"selected: {focus} plus functions {'and callers/calees' if direction == 'both' else ('called by it' if direction == 'out' else 'that call it')} "
            f"within {depth} hop{'s' if depth != 1 else ''}, nearest first, "
            f"capped at {node_cap} nodes"
        ),
        "complete": (len(nodes) == total and hidden_callees == 0
                     and hidden_callers == 0),
        "note": ("this is a selection, not the whole call graph: "
                 f"{len(nodes)} of {total} functions shown, "
                 f"{total - reachable} not reachable within {depth} hops, "
                 f"{hidden_callees + hidden_callers} edges lead outside the "
                 "selection"),
    }

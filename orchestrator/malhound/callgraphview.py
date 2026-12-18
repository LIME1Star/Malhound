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

import json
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


def _behaviour_score(blocks: list[str], labels: dict[str, Any]) -> tuple[int, int]:
    """How worth drawing a function is: behaviors first, then its own calls."""
    d = _derive(blocks, labels)
    return (1 if d["categories"] else 0, len(d["apis"]))


def select_view(cfg: dict[str, Any], focus: str | None = None,
                depth: int = 2, node_cap: int = NODE_CAP,
                direction: str = "both",
                caller_cap: int = 3,
                callee_cap: int = 6) -> dict[str, Any]:
    """A readable path anchored on `focus`, with its gaps stated in counts.

    The shape is deliberate: callers above the function, the function, the
    callees it makes sense to look at below. Callees that carry a recorded
    behavior are drawn before plain ones, because a graph of functions that
    do nothing identifiable is not a picture worth opening. Everything not
    drawn is counted, and the count says how many of the undrawn callees had
    no recorded behavior at all.
    """
    functions = cfg.get("functions") or []
    if not functions:
        return {"available": False,
                "note": "no functions in this artifact; run recursive disasm"}
    by_va = {f["va"]: f for f in functions}
    entries = [f["va"] for f in functions]
    callees, callers, unresolved = _calls(cfg)
    focus_choice = "requested"
    if focus is None:
        focus = entries[0]
        focus_choice = "entry"
        if not callers.get(focus) and not callees.get(focus):
            # An ELF artifact starts at the file's entry thunk (a push and a
            # jmp through the GOT), which has no call edges at all, so the
            # Call graph tab opened on one node with nothing around it on
            # every Linux binary. Anchor on the function with the most
            # resolved call edges instead, and say that is what happened.
            best = max(entries,
                       key=lambda va: (len(callers.get(va, []))
                                       + len(callees.get(va, [])),
                                       -int(va, 16)))
            if callers.get(best) or callees.get(best):
                focus = best
                focus_choice = "most-connected"
    if focus not in by_va:
        return {"available": False,
                "note": f"{focus} is not a function entry in this artifact"}
    depth = max(0, min(int(depth), MAX_DEPTH))
    node_cap = max(1, min(int(node_cap), 200))
    caller_cap = max(0, min(int(caller_cap), 40))
    callee_cap = max(0, min(int(callee_cap), 200))

    semantics = cfg.get("semantics") or {}
    sem = semantics.get("functions") or {}
    block_labels = semantics.get("blocks") or {}

    def rank(va: str) -> tuple[int, int, str]:
        score = _behaviour_score(by_va[va].get("blocks") or [], block_labels)
        return (-score[0], -score[1], va)

    shown_callers: list[str] = []
    if direction in ("both", "in"):
        shown_callers = sorted(callers.get(focus, []), key=rank)[:caller_cap]

    shown_callees: list[str] = []
    discovered: list[str] = []
    seen = {focus, *shown_callers}
    frontier = [focus] if direction in ("both", "out") else []
    for _ in range(depth):
        nxt: list[str] = []
        for va in frontier:
            for c in sorted(callees.get(va, []), key=rank):
                if c in seen:
                    continue
                seen.add(c)
                discovered.append(c)
                if len(shown_callees) < callee_cap:
                    shown_callees.append(c)
                    nxt.append(c)
        frontier = nxt
        if len(shown_callees) >= callee_cap:
            break

    shown = [focus, *shown_callers, *shown_callees][:node_cap]
    shown_set = set(shown)
    # anything reachable through calls that the node cap or the budgets kept
    # out of the picture is counted, never silently missing
    undrawn = [v for v in discovered if v not in shown_set]

    nodes = []
    for va in shown:
        f = by_va[va]
        own_blocks = f.get("blocks") or []
        derived = _derive(own_blocks, block_labels)
        s = sem.get(va) or {}
        nodes.append({
            "va": va,
            "role": ("focus" if va == focus else
                     "caller" if va in shown_callers else "callee"),
            "blocks": len(own_blocks),
            "summary": s.get("summary") or derived["summary"],
            "categories": s.get("categories") or derived["categories"],
            "apis": s.get("apis") or derived["apis"],
            "confidence": s.get("confidence") or derived["confidence"],
            "unresolved_calls": unresolved.get(va, 0),
        })

    edges = []
    for src in shown:
        for dst in callees.get(src, []):
            if dst in shown_set:
                edges.append({"from": src, "to": dst, "type": "call"})
    for src in shown_callers:
        if focus in shown_set and src in shown_set:
            edges.append({"from": src, "to": focus, "type": "call"})
    # de-duplicate: a caller that is also a callee appears twice
    uniq, seen_edges = [], set()
    for e in edges:
        k = e["from"] + ">" + e["to"]
        if k in seen_edges:
            continue
        seen_edges.add(k)
        uniq.append(e)
    edges = uniq

    plain_undrawn = sum(1 for v in undrawn
                        if not _behaviour_score(by_va[v].get("blocks") or [],
                                                block_labels)[0])
    hidden_callers = max(0, len(callers.get(focus, [])) - len(shown_callers))
    total = len(functions)
    reachable = len(seen)
    note = (
        f"{len(nodes)} of {total} functions drawn: the selected function, "
        f"{len(shown_callers)} of its {len(callers.get(focus, []))} callers and "
        f"{len(shown_callees)} of the {len(callees.get(focus, []))} it calls "
        f"directly; {len(undrawn)} further callee"
        f"{'s' if len(undrawn) != 1 else ''} not drawn "
        f"({plain_undrawn} of them with no recorded behavior), "
        f"{hidden_callers} callers not drawn; "
        f"{total - reachable} functions are not reachable from it within "
        f"{depth} hop{'s' if depth != 1 else ''}"
    )
    out = {
        "available": True,
        "focus": focus,
        "focus_choice": focus_choice,
        "depth": depth,
        "direction": direction,
        "nodes": nodes,
        "edges": edges,
        "totals": {
            "functions_in_artifact": total,
            "functions_in_view": len(nodes),
            "functions_reachable_within_depth": reachable,
            "not_reachable_within_depth": total - reachable,
            "callees_total": len(callees.get(focus, [])),
            "callees_drawn": len([v for v in shown if v in set(shown_callees)]),
            "callees_undrawn": len(undrawn),
            "callees_undrawn_without_behavior": plain_undrawn,
            "callers_total": len(callers.get(focus, [])),
            "callers_drawn": len(shown_callers),
            "callers_undrawn": hidden_callers,
            "edges_outside_view": len(undrawn) + hidden_callers,
            "node_cap": node_cap,
            "caller_cap": caller_cap,
            "callee_cap": callee_cap,
        },
        "criteria": (
            f"selected: {focus}, up to {caller_cap} callers and {callee_cap} "
            f"callees within {depth} hop{'s' if depth != 1 else ''}, "
            "behaviour-bearing callees first"
        ),
        "complete": len(nodes) == total and not undrawn and not hidden_callers,
        "note": note,
    }
    size = _bytes(out)
    if size > VIEW_CAP:
        return {"available": False, "oversize": True, "payload_bytes": size,
                "view_cap": VIEW_CAP,
                "note": (f"this selection serialises to {size} bytes, over the "
                         f"{VIEW_CAP}-byte viewer budget. Nothing was dropped: "
                         "ask for fewer functions.")}
    out["payload_bytes"] = size
    return out


# ---------------------------------------------------------------------------
# A light summary of the same artifact. The call-graph tab needs the function
# list, the counts and the coverage; it does not need 186,369 blocks and a
# million instructions. This is not a second artifact format: it is the same
# single artifact, read and summarised, so the graph path never carries the
# whole thing.
# ---------------------------------------------------------------------------

def summarize(cfg: dict[str, Any]) -> dict[str, Any]:
    functions = cfg.get("functions") or []
    blocks = cfg.get("blocks") or []
    edges = cfg.get("edges") or []
    semantics = cfg.get("semantics") or {}
    # Named calls whose target has no body in this file. They are not edges
    # and not reachability: the destination is outside the sample, so it is
    # listed as a fact about the block rather than drawn as a node.
    ext: list[dict[str, Any]] = []
    for b in blocks:
        for c in b.get("external_calls") or []:
            if len(ext) < 500:
                ext.append({"name": c.get("name"),
                            "source": c.get("source"),
                            "va": c.get("va"),
                            "block": b.get("start")})
    return {
        "available": True,
        "summary": True,
        "schema": cfg.get("schema", 1),
        "functions": [
            {"va": f["va"], "name": f.get("name"),
             "block_count": len(f.get("blocks") or [])}
            for f in functions
        ],
        "counts": {
            "functions": len(functions),
            "blocks": len(blocks),
            "edges": len(edges),
            "instructions": sum(int(b.get("instruction_count") or 0)
                                for b in blocks),
        },
        "external_calls": ext,
        "external_call_count": len(ext),
        "unresolved_control_flow_blocks": cfg.get(
            "unresolved_control_flow_blocks"),
        "reachability": cfg.get("reachability") or {},
        "coverage": cfg.get("coverage") or {},
        "ownership": cfg.get("ownership") or {},
        "limitations": cfg.get("limitations") or [],
        "jump_tables": cfg.get("jump_tables") or [],
        "semantics": {"stats": semantics.get("stats") or {}},
        "note": ("summary only: the blocks and edges are not part of this "
                 "answer. Open the Listing or the graph view for the "
                 "instructions themselves. External calls are named imports "
                 "with no body in this file: they are listed, never drawn as "
                 "nodes, and they are not reachability."),
    }


# ---------------------------------------------------------------------------
# Instruction detail, fetched only when a reader asks for one block. This is
# the payload the graph deliberately does not carry: the blocks are where the
# megabytes live, so they arrive one block at a time and never with the graph.
# ---------------------------------------------------------------------------

DETAIL_CAP = 40_000_000

# The viewer holds the summary, one selection and at most one open detail at a
# time. This is the budget those three share.
VIEW_CAP = 40_000_000


def _bytes(obj: Any) -> int:
    return len(json.dumps(obj, separators=(",", ":")).encode())


def combined_bytes(*parts: Any) -> int:
    """What the viewer is holding: summary + selection + open detail."""
    return sum(_bytes(p) for p in parts if p is not None)


def block_detail(cfg: dict[str, Any], start: str,
                 cap: int = DETAIL_CAP) -> dict[str, Any]:
    """The instructions of one block, with the cap enforced on this answer."""
    blocks = cfg.get("blocks") or []
    labels = (cfg.get("semantics") or {}).get("blocks") or {}
    block = next((b for b in blocks if b.get("start") == start), None)
    if block is None:
        return {"available": False,
                "note": f"no block at {start} in this artifact"}
    insns = block.get("instructions") or []
    out = {
        "available": True,
        "block": {
            "start": block.get("start"),
            "end": block.get("end"),
            "instruction_count": block.get("instruction_count") or len(insns),
            "instructions": insns,
        },
        "label": labels.get(start),
        "detail_cap": cap,
        "note": ("instructions for this block only; the graph view carries "
                 "none of them"),
    }
    size = len(json.dumps(out, separators=(",", ":")).encode())
    if size > cap:
        return {"available": False,
                "oversize": True,
                "payload_bytes": size,
                "detail_cap": cap,
                "note": (f"this block's instructions serialise to {size} "
                         f"bytes, over the {cap}-byte viewer cap. Nothing was "
                         "truncated; narrow the request to fewer instructions.")}
    out["payload_bytes"] = size
    return out


def bundle_view(cfg: dict[str, Any], focus: str | None = None,
                node_cap: int = NODE_CAP, caller_cap: int = 3,
                callee_cap: int = 6, detail_block: str | None = None,
                mode: str | None = None, depth: int = 2,
                cap: int = VIEW_CAP) -> dict[str, Any]:
    """Summary + selection + detail as one answer, under one budget.

    Each piece can be small on its own and still add up past the cap. This is
    the place that sum is checked: if the three together exceed `cap`, the
    answer is an explicit refusal that names the parts and their sizes, so a
    reader can shrink the selection rather than wonder why the view is empty.

    `mode="all"` is the Entire graph choice: the selection is every recovered
    function and every resolved direct call, and it is measured under the same
    budget as any other selection. This is the one answer the viewer asks for,
    so the budget is enforced on the path the app actually takes rather than on
    three separate calls that each look small.
    """
    summary = summarize(cfg)
    if mode == "all":
        view = select_all(cfg, cap=cap)
    else:
        view = select_view(cfg, focus=focus, depth=depth, node_cap=node_cap,
                           caller_cap=caller_cap, callee_cap=callee_cap)
    detail = None
    if detail_block:
        detail = block_detail(cfg, detail_block)
    parts = {"summary": _bytes(summary),
             "selection": (view.get("payload_bytes") or _bytes(view)),
             "detail": _bytes(detail) if detail is not None else 0}
    total = sum(parts.values())
    if not view.get("available"):
        # The selection alone was already over the budget: say so, with the
        # size it would have been and what the reader can do instead.
        return {
            "available": False,
            "oversize": bool(view.get("oversize")),
            "stage": "selection",
            "mode": mode,
            "parts": parts,
            "payload_bytes": total,
            "view_cap": cap,
            "note": view.get("note"),
            "fallback": view.get("fallback") or (
                "choose a function count instead of Entire graph"),
        }
    if total > cap:
        return {
            "available": False,
            "oversize": True,
            "stage": "total",
            "mode": mode,
            "parts": parts,
            "payload_bytes": total,
            "view_cap": cap,
            "note": (f"summary {parts['summary']:,} + selection "
                     f"{parts['selection']:,} + detail {parts['detail']:,} = "
                     f"{total:,} bytes, over the {cap:,}-byte viewer budget. "
                     "Ask for fewer functions or close the detail."),
            "fallback": "choose a smaller function count, or close the open "
                        "detail",
        }
    return {"available": True, "summary": summary, "view": view,
            "detail": detail, "parts": parts, "payload_bytes": total,
            "view_cap": cap, "mode": mode}


def select_all(cfg: dict[str, Any], cap: int = VIEW_CAP) -> dict[str, Any]:
    """The entire call graph: every recovered function, every resolved call.

    This is the whole graph at the level the analyzer actually recovered -
    functions and direct calls between them. It is not every block and not
    every instruction; those are what the 182 MB artifact is made of, and the
    note says so rather than letting "entire" imply otherwise.
    """
    functions = cfg.get("functions") or []
    if not functions:
        return {"available": False,
                "note": "no functions in this artifact; run recursive disasm"}
    callees, callers, unresolved = _calls(cfg)
    semantics = cfg.get("semantics") or {}
    sem = semantics.get("functions") or {}
    block_labels = semantics.get("blocks") or {}
    nodes = []
    for f in functions:
        va = f["va"]
        own = f.get("blocks") or []
        derived = _derive(own, block_labels)
        s = sem.get(va) or {}
        nodes.append({
            "va": va,
            "blocks": len(own),
            "summary": s.get("summary") or derived["summary"],
            "categories": s.get("categories") or derived["categories"],
            "confidence": s.get("confidence") or derived["confidence"],
            "unresolved_calls": unresolved.get(va, 0),
        })
    edges = [{"from": a, "to": b, "type": "call"}
             for a, dsts in callees.items() for b in dsts]
    out = {
        "available": True,
        "mode": "all",
        "nodes": nodes,
        "edges": edges,
        "totals": {
            "functions_in_artifact": len(functions),
            "functions_in_view": len(nodes),
            "resolved_call_edges": len(edges),
            "unresolved_calls": sum(unresolved.values()),
        },
        "complete": True,
        "note": ("entire recovered call graph: every function and every "
                 "resolved direct call in this artifact. Blocks and "
                 "instruction text are not included - open a node for those."),
    }
    size = _bytes(out)
    if size > cap:
        return {
            "available": False,
            "oversize": True,
            "payload_bytes": size,
            "view_cap": cap,
            "totals": out["totals"],
            "note": (f"the entire call graph serialises to {size:,} bytes, "
                     f"over the {cap:,}-byte viewer budget. Nothing was "
                     "dropped: narrow the selection instead."),
            "fallback": "choose a function count instead of Entire graph",
        }
    out["payload_bytes"] = size
    return out

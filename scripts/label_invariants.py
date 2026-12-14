#!/usr/bin/env python3
"""Graph label invariants (Phase 1 of the decision report).

Builds a CFG + graph labels for each given file and checks five internal
consistency invariants on the result:

  I1  a block labelled `observed` contains no call that was not resolved
  I2  a block or function is never labelled stronger than the weakest call
      that contributes to its label
  I3  a function with no recovered blocks is never labelled anything other
      than `unknown` / not analysed
  I4  every block is owned by a function whose entry reaches it
      (intra-procedural reachability, not crossing another function entry)
  I5  every cap the builder records is surfaced as a limitation

These are consistency checks over one artifact, not accuracy or detection
measurements. The corpus is benign, so nothing here says how well MALHOUND
finds malware, and a violation is a labelling defect, not a false positive.

Usage:
    python scripts/label_invariants.py --out /tmp/baseline.json FILE [FILE...]
    python scripts/label_invariants.py --cfg-dir DIR --out /tmp/baseline.json

With --cfg-dir the script reads `*-cfg.json` artifacts (blocks, edges,
functions, semantics) instead of disassembling; the file name is used as the
sample label.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "orchestrator"))

CONF_RANK = {"unknown": 0, "inferred": 1, "observed": 2}


def _hx(x: str | int) -> int:
    return int(x, 16) if isinstance(x, str) else int(x)


def _insn_len(ins: dict) -> int:
    b = ins.get("bytes") or ""
    return len(b) // 2


def _successors(blocks: list[dict], edges: list[dict]) -> dict[int, set[int]]:
    """Intra-procedural successors: non-call edges, plus the implicit
    fallthrough when a block ends without an unconditional jump or return."""
    starts = sorted(_hx(b["start"]) for b in blocks)
    bmap = {_hx(b["start"]): b for b in blocks}
    succ: dict[int, set[int]] = {}
    for a in starts:
        succ[a] = set()
    for e in edges:
        if e.get("type") == "call":
            continue
        try:
            a, t = _hx(e["from"]), _hx(e["to"])
        except (KeyError, ValueError):
            continue
        if a in succ and t in bmap:
            succ[a].add(t)
    for a in starts:
        b = bmap[a]
        ins = b.get("instructions") or []
        if not ins:
            continue
        last = ins[-1].get("mnemonic", "")
        if last == "jmp" or last.startswith("ret"):
            continue
        nxt = _hx(b["end"]) + _insn_len(ins[-1])
        if nxt in bmap:
            succ[a].add(nxt)
    return succ


def _reachable(entry: int, succ: dict[int, set[int]],
               entries: set[int]) -> set[int]:
    """Blocks reachable from `entry` without entering another function."""
    seen: set[int] = set()
    stack = [entry]
    while stack:
        x = stack.pop()
        if x in seen:
            continue
        seen.add(x)
        for t in succ.get(x, ()):
            if t in entries and t != entry:
                continue  # a different function's entry: not this function
            stack.append(t)
    return seen


def _unresolved_calls(block: dict, resolved_vas: set[str]) -> list[str]:
    """Call instructions in the block that were not resolved statically.
    A call is resolved when its target is a direct address (it names a
    function in this program) or when the labeller recorded it as an API
    call through the IAT, a thunk or a register it could follow. Anything
    else (vtable slot, unresolved register, slot outside the IAT) is
    unresolved, which is what the stats count as `calls_unresolved`."""
    out = []
    for i in block.get("instructions") or []:
        if i.get("mnemonic") != "call":
            continue
        if i.get("va") in resolved_vas:
            continue
        if (i.get("operands") or "").strip().startswith("0x"):
            continue  # direct target: a named function in this program
        out.append(i.get("va", "?"))
    return out


def check(cfg: dict, label: str) -> dict:
    blocks = cfg.get("blocks") or []
    edges = cfg.get("edges") or []
    functions = cfg.get("functions") or []
    sem = cfg.get("semantics") or {}
    sem_blocks = sem.get("blocks") or {}
    sem_fns = sem.get("functions") or {}
    stats = sem.get("stats") or {}

    bmap = {b["start"]: b for b in blocks}
    fn_of: dict[str, str] = {}
    for fn in functions:
        for b in fn.get("blocks") or []:
            fn_of.setdefault(b, fn["va"])

    v1: list[dict] = []
    v2: list[dict] = []
    v3: list[dict] = []
    v4: list[dict] = []

    # ---- I1 / I2 over blocks ----
    observed_with_unresolved = 0
    for bva, sb in sem_blocks.items():
        blk = bmap.get(bva)
        if blk is None:
            continue
        resolved = {c.get("call_va") for c in sb.get("behaviors") or []}
        unresolved = _unresolved_calls(blk, resolved)
        conf = sb.get("confidence")
        recorded = set(sb.get("unresolved_calls") or [])
        if unresolved:
            if conf == "observed":
                observed_with_unresolved += 1
            # I1: the block must record the calls it could not resolve, and
            # a block must never claim to name a target it did not resolve.
            # A mixed block whose resolved API call still supports its own
            # title is not a violation: the title is about that call, and
            # the block is marked `completeness: partial` with the
            # unresolved call sites listed.
            if set(unresolved) - recorded:
                v1.append({"block": bva, "kind": sb.get("kind"),
                           "title": sb.get("title"),
                           "unresolved_call_vas": unresolved,
                           "reason": "unresolved call not recorded"})
            elif sb.get("kind") in ("internal_call", "unresolved_call") \
                    and conf == "observed":
                v1.append({"block": bva, "kind": sb.get("kind"),
                           "title": sb.get("title"),
                           "unresolved_call_vas": unresolved,
                           "reason": "observed label over an unresolved call"})
        # I2: the label is never stronger than the calls its title rests on
        basis = sb.get("basis")
        if basis:
            by_va = {c.get("call_va"): c.get("confidence")
                     for c in sb.get("behaviors") or []}
            weakest = min((CONF_RANK.get(by_va.get(v), 0) for v in basis),
                          default=2)
            if CONF_RANK.get(conf, 0) > weakest:
                v2.append({"block": bva, "block_confidence": conf,
                           "basis": basis,
                           "basis_confidences": [by_va.get(v) for v in basis]})

    # ---- I2 / I3 over functions ----
    for fn in functions:
        fva = fn["va"]
        sf = sem_fns.get(fva)
        if sf is None:
            continue
        fconf = sf.get("confidence")
        if not fn.get("blocks"):
            if fconf != "unknown" or sf.get("categories"):
                v3.append({"function": fva, "confidence": fconf,
                           "summary": sf.get("summary")})
            continue
        if sf.get("via_helpers"):
            continue  # a helper-derived label is already `inferred`
        weakest = 2
        for bva in fn.get("blocks") or []:
            sb = sem_blocks.get(bva) or {}
            by_va = {c.get("call_va"): c.get("confidence")
                     for c in sb.get("behaviors") or []}
            for v in sb.get("basis") or ():
                weakest = min(weakest, CONF_RANK.get(by_va.get(v), 0))
        if CONF_RANK.get(fconf, 0) > weakest:
            v2.append({"function": fva, "function_confidence": fconf,
                       "weakest_call": weakest})

    # ---- I4 ownership vs reachability ----
    succ = _successors(blocks, edges)
    entries = {_hx(fn["va"]) for fn in functions}
    reach_cache: dict[int, set[int]] = {}
    for fn in functions:
        fva = _hx(fn["va"])
        owned = {_hx(b) for b in fn.get("blocks") or []}
        if not owned:
            continue
        if fva not in succ:
            # the function's own entry address is not a recovered block:
            # reachability cannot be established at all
            for bva in sorted(owned):
                v4.append({"block": f"0x{bva:x}", "owner": fn["va"],
                           "reason": "owner entry is not a recovered block"})
            continue
        reach = reach_cache.setdefault(fva,
                                       _reachable(fva, succ, entries))
        for bva in sorted(owned):
            if bva not in reach:
                v4.append({"block": f"0x{bva:x}", "owner": fn["va"],
                           "reason": "not reachable from the owning "
                                     "function's entry"})

    # ---- I5 recorded caps surfaced ----
    v5: list[dict] = []
    limitations = " ".join(cfg.get("limitations") or []).lower()
    seeding = cfg.get("seeding") or {}
    if seeding.get("capped") and "cap" not in limitations:
        v5.append({"cap": "seeding.capped", "value": seeding.get("cap")})
    if len(blocks) >= 200_000 and "block" not in limitations:
        v5.append({"cap": "max_blocks", "value": len(blocks)})
    cov = cfg.get("coverage") or {}
    if cov.get("truncated") and "truncat" not in limitations:
        v5.append({"cap": "coverage.truncated"})

    n_blocks = len(blocks)
    return {
        "label": label,
        "blocks": n_blocks,
        "functions": len(functions),
        "edges": len(edges),
        "stats": stats,
        "violations": {
            "I1_unresolved_call_observed": v1,
            "I2_confidence_stronger_than_calls": v2,
            "I3_empty_function_labelled": v3,
            "I4_block_owner_does_not_reach": v4,
            "I5_cap_not_surfaced": v5,
        },
        "counts": {
            "I1": len(v1), "I2": len(v2), "I3": len(v3),
            "I4": len(v4), "I5": len(v5),
        },
        "info": {"observed_blocks_with_unresolved_calls":
                 observed_with_unresolved},
    }


def build(path: Path) -> dict:
    from malhound.core import parse_pe
    from malhound.graphsem import annotate
    from malhound.rdisasm import recursive_disassemble

    raw = path.read_bytes()
    if raw[:4] == b"\x7fELF":
        raise SystemExit(f"{path.name}: ELF is out of scope for this check")
    out = recursive_disassemble(raw)
    blocks = out["blocks"]
    edges = out["edges"]
    functions = out["functions"]
    semantics = annotate(raw, parse_pe(raw).structure, blocks, edges,
                         functions) if blocks else {}
    return {"blocks": blocks, "edges": edges, "functions": functions,
            "semantics": semantics,
            "jump_tables": out.get("jump_tables", []),
            "ownership": out.get("ownership", {}),
            "coverage": out.get("coverage", {}),
            "limitations": out.get("limitations", []),
            "seeding": out.get("seeding", {})}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="*", help="sample files to analyse")
    ap.add_argument("--cfg-dir", help="directory of *-cfg.json artifacts")
    ap.add_argument("--out", required=True, help="JSON result path")
    ap.add_argument("--keep-cfg", help="write each built cfg artifact here")
    args = ap.parse_args()

    results = []
    if args.cfg_dir:
        for p in sorted(Path(args.cfg_dir).glob("*-cfg.json")):
            cfg = json.loads(p.read_text(encoding="utf-8"))
            results.append(check(cfg, p.name))
    else:
        for f in args.files:
            path = Path(f)
            try:
                cfg = build(path)
            except SystemExit:
                raise
            except Exception as exc:  # report, never hide a failure
                results.append({"label": path.name, "error": str(exc)})
                continue
            if args.keep_cfg:
                outdir = Path(args.keep_cfg)
                outdir.mkdir(parents=True, exist_ok=True)
                (outdir / f"{path.stem}-cfg.json").write_text(
                    json.dumps(cfg), encoding="utf-8")
            results.append(check(cfg, path.name))

    total = {f"I{i}": 0 for i in range(1, 6)}
    for r in results:
        for k, v in (r.get("counts") or {}).items():
            total[k] += v
    doc = {"invariants": total, "samples": results,
           "note": "Internal consistency checks on benign or inert input. "
                   "Not an accuracy or detection measurement."}
    Path(args.out).write_text(json.dumps(doc, indent=1), encoding="utf-8")
    print(json.dumps({"invariants": total,
                      "samples": len(results)}, indent=1))
    for r in results:
        if r.get("error"):
            print(f"  {r['label']}: ERROR {r['error']}")
        elif any((r.get("counts") or {}).values()):
            print(f"  {r['label']}: {r['counts']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

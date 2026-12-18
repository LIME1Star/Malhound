"""Recursive-descent CFG for ELF x86 / x86-64.

NOT WIRED IN YET. It works and it is tested (orchestrator/tests/
test_elfcfg.py), but the linear artifact the app uses today still carries two
things this does not: the declared symbol name on each function, and the
named GOT/PLT call on each block. Losing those would take evidence out of the
pseudo-C and the report, so the app keeps the linear CFG until they are
ported. On /usr/bin/ls this pass finds 252 functions, 3,543 blocks and 6,149
edges in 0.5 s and reaches 81% of executable bytes, where the linear sweep
"reaches" 100% by counting data inside executable sections as code.



The ELF path used to stop at a linear sweep: every executable byte decoded
in order, blocks cut at branch targets, functions guessed from call targets.
That is enough to show something, but it cannot tell code from data inside
an executable section, and a jump table's bytes decode as plausible
instructions.

This reuses the PE path's own CFGBuilder - the same descent, block splitting,
edge bookkeeping and ownership pass - over an ELF image instead of a PE one.
Only the seeding differs, because ELF has no .pdata:

- the entry point the file declares,
- declared function symbols (.symtab, or .dynsym in a stripped binary),
- PLT stubs, which are real callable entry points named by the relocation
  table,
- and then, as a labelled second pass, the direct call targets the linear
  sweep found that the descent did not reach (heuristic candidate starts,
  never presented as guaranteed boundaries).

Non-x86 machines are not attempted here: the caller keeps the linear sweep
and says so, rather than decoding ARM or MIPS as the wrong architecture.
"""
from __future__ import annotations

from typing import Any

from .elf import parse_elf
from .rdisasm import CFGBuilder, _hx

X86_MACHINES = {"x86_64": True, "i386": False, "x86": False}


def _num(v: Any) -> int:
    """ELF fields are a mix of ints and "0x..." strings; accept both."""
    if isinstance(v, int):
        return v
    return _hx(v)


class _ElfImage:
    """Mapped view of an ELF: VA <-> file bytes for loadable segments."""

    def __init__(self, data: bytes, elf: dict[str, Any]):
        self.data = data
        self.base = 0
        self.regions: list[dict[str, Any]] = []
        for seg in elf.get("segments") or []:
            if seg.get("type") != "LOAD":
                continue
            off = _num(seg.get("offset"))
            vaddr = _num(seg.get("vaddr"))
            size = min(_num(seg.get("filesz")), len(data) - off)
            if size <= 0:
                continue
            flags = seg.get("flags") or ""
            self.regions.append({
                "name": f"LOAD@{hex(vaddr)}",
                "va": vaddr,
                "bytes": data[off:off + size],
                "exec": "x" in flags,
                "read": "r" in flags,
            })
        self.regions.sort(key=lambda r: r["va"])

    def region_at(self, va: int) -> dict[str, Any] | None:
        for r in self.regions:
            if r["va"] <= va < r["va"] + len(r["bytes"]):
                return r
        return None

    def read(self, va: int, n: int) -> bytes | None:
        r = self.region_at(va)
        if not r:
            return None
        off = va - r["va"]
        return r["bytes"][off:off + n]

    def executable(self, va: int) -> bool:
        r = self.region_at(va)
        return bool(r and r["exec"])


def recursive_disassemble_elf(data: bytes, max_blocks: int = 200_000,
                              max_seeds: int = 20_000) -> dict[str, Any]:
    """A recursive-descent CFG for an ELF, or a stated refusal."""
    out: dict[str, Any] = {"functions": [], "blocks": [], "edges": [],
                           "jump_tables": [], "coverage": {}, "seeding": {},
                           "ownership": {}, "limitations": [],
                           "mode": "recursive", "is64": None,
                           "elf_roots": {}}
    elf = parse_elf(data)
    machine = elf.get("machine")
    if machine not in X86_MACHINES:
        out["mode"] = "unsupported_machine"
        out["limitations"].append(
            f"ELF machine is {machine}; recursive descent is implemented for "
            "x86 and x86-64. The linear sweep is used instead, and it says "
            "so: decoding another architecture's bytes as x86 would be a "
            "fabrication.")
        return out
    is64 = X86_MACHINES[machine]
    out["is64"] = is64
    image = _ElfImage(data, elf)
    if not any(r["exec"] for r in image.regions):
        out["mode"] = "no_executable_segment"
        out["limitations"].append(
            "No executable LOAD segment: nothing to disassemble.")
        return out

    builder = CFGBuilder(image, is64, max_blocks=max_blocks)
    roots: list[tuple[int, str, bool]] = []
    entry = _num(elf.get("entry"))
    if entry and image.executable(entry):
        roots.append((entry, "elf_entry", False))
    syms = elf.get("function_symbols") or []
    for s in syms:
        va = _num(s.get("addr"))
        if va and image.executable(va):
            roots.append((va, "symbol", False))
    plt_roots = 0
    for p in elf.get("plt_relocs") or []:
        va = p.get("stub_va") or p.get("va")
        if va is None:
            continue
        va = _num(va)
        if va and image.executable(va):
            roots.append((va, "plt_stub", False))
            plt_roots += 1
    out["elf_roots"] = {"entry": bool(entry and image.executable(entry)),
                        "symbols": len(syms), "plt_stubs": plt_roots}
    builder.descend(roots)

    # Second pass: direct call targets the linear sweep saw that the descent
    # never reached. Same honesty label as the PE path: heuristic candidate
    # starts, never guaranteed boundaries.
    from .disasm import disassemble_elf
    lin = disassemble_elf(data, 200_000)
    seed_kinds = ("call_target", "symbol", "plt_stub", "eh_frame",
                  "entry_point")
    cands = {int(f["va"], 16) for f in lin.get("functions", [])
             if f.get("kind") in seed_kinds}
    reached = builder.reached_bytes()
    seeds = sorted(c for c in cands
                   if image.executable(c) and c not in reached)
    capped = False
    if len(seeds) > max_seeds:
        seeds = seeds[:max_seeds]
        capped = True
    out["seeding"] = {
        "linear_candidates": len(cands),
        "seeds_planted": len(seeds),
        "capped": capped,
        "note": "Seeds are linear-sweep call targets not reached from the "
                "declared roots; they are heuristic candidate function "
                "starts, never guaranteed boundaries.",
    }
    builder.descend([(v, "linear_seed", True) for v in seeds])

    reached_map: dict[str, int] = {}
    total_exec = 0
    cov = builder.covered_bytes
    for r in image.regions:
        if not r["exec"]:
            continue
        lo, hi = r["va"], r["va"] + len(r["bytes"])
        total_exec += len(r["bytes"])
        reached_map[r["name"]] = cov.count_in(lo, hi)
    reached_total = sum(reached_map.values())
    out["coverage"] = {
        "mode": "recursive_descent",
        "executable_bytes": total_exec,
        "reached_bytes": reached_total,
        "reached_fraction": (round(reached_total / total_exec, 4)
                             if total_exec else 0.0),
        "per_segment": reached_map,
        "note": "Recursive descent from the entry point, declared function "
                "symbols and PLT stubs. Unreached executable bytes are data, "
                "alignment, or code reachable only through unresolved "
                "indirect flows. They are reported, not guessed.",
    }
    # Carry the two attributions the linear artifact already establishes,
    # by address, so switching the app to this pass does not take evidence
    # away: the declared symbol name on a function, and the named GOT/PLT
    # call on an instruction.
    names = {}
    for sym in syms:
        va = _num(sym.get("addr"))
        if va and sym.get("name"):
            names.setdefault(va, sym["name"])
    # PLT stubs and any other function the linear listing named carry their
    # name over too, so a lifted call reads "getenv@plt()" rather than
    # "sub_000046A0()".
    for f in lin.get("functions") or []:
        if f.get("name"):
            names.setdefault(int(f["va"], 16), f["name"])
    named_calls = {}
    for ins in lin.get("_instructions") or []:
        if ins.get("callee"):
            named_calls[int(ins["va"], 16)] = (ins["callee"],
                                               ins.get("callee_source",
                                                       "direct"))
    for fn in builder.functions.values():
        fn["name"] = names.get(_hx(fn["va"]))
    external = 0
    for b in builder.blocks.values():
        ext = []
        for ins in b.get("instructions") or []:
            hit = named_calls.get(int(ins["va"], 16))
            if not hit:
                continue
            ins["callee"], ins["callee_source"] = hit
            ext.append({"name": hit[0], "source": hit[1], "va": ins["va"]})
        if ext:
            b["external_calls"] = ext
            external += len(ext)
    if external:
        builder.limitations.append(
            f"{external} call(s) resolve to an imported name with no body in "
            "this file; they are listed on their block as external calls "
            "rather than drawn as edges.")
    builder._finalize_ownership()
    if len(builder.blocks) >= builder.max_blocks:
        builder.limitations.append(
            f"Block cap reached: descent stopped at max_blocks="
            f"{builder.max_blocks} blocks.")
    out["functions"] = sorted(builder.functions.values(),
                              key=lambda f: _hx(f["va"]))
    out["blocks"] = [builder.blocks[k] for k in sorted(builder.blocks)]
    out["edges"] = builder.edges
    out["jump_tables"] = builder.jump_tables
    out["ownership"] = builder.ownership
    # The same two reachability measures the linear artifact reports, on this
    # pass's own blocks, so the report keeps the rows instead of dropping
    # them: from the file's declared entry point, and separately from the
    # entry points it declares for its own functions.
    from .disasm import direct_reachability
    blist = [builder.blocks[k] for k in sorted(builder.blocks)]
    if entry and image.executable(entry):
        reach = direct_reachability(blist, builder.edges, [f"0x{entry:x}"])
        reach["note"] = (
            "Reachability over direct edges from the file's declared entry "
            "point, measured on the blocks the recursive descent recovered. "
            "Decoding and reaching are different measures: bytes the descent "
            "never decoded are absent here, not merely unreached.")
        fn_roots = [f["va"] for f in out["functions"]][:5000]
        if fn_roots:
            reach_fn = direct_reachability(blist, builder.edges, fn_roots)
            reach_fn["mode"] = "direct_edges_from_declared_functions"
            reach_fn["note"] = (
                "Reachability over direct edges from the entry points this "
                "file declares for its own functions. It is not reachability "
                "from the program entry point.")
            reach["from_declared_functions"] = reach_fn
        out["reachability"] = reach
    out["limitations"].extend(builder.limitations)
    return out

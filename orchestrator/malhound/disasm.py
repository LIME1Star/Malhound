"""Capstone-backed disassembly workspace data (PRD section 9).

Produces instruction listings for executable sections, candidate function
starts (documented heuristics, always marked as candidates), direct
cross-references, and basic blocks for control-flow exploration. Uncertainty
is explicit: heuristic function boundaries are never presented as guaranteed.
"""
from __future__ import annotations

import re
from typing import Any

import capstone

from .core import parse_pe


def _hex(s: str | None) -> int:
    if not s:
        return 0
    return int(s, 16)


def disassemble_sample(data: bytes, max_instructions: int = 200_000) -> dict[str, Any]:
    """Disassemble executable sections of a PE image. Returns a document with
    instructions, candidate functions, xrefs, basic blocks and limitations."""
    if data[:4] == b"\x7fELF":
        return disassemble_elf(data, max_instructions)
    result = parse_pe(data)
    out: dict[str, Any] = {
        "parse_status": result.status,
        "functions": [],
        "xrefs": [],
        "instructions_artifact_hint": None,
        "limitations": [],
    }
    if not result.is_pe:
        out["limitations"].append(
            "File is not a supported PE; no disassembly attempted.")
        return out

    st = result.structure
    machine = st.get("machine")
    if str(st.get("machine_raw")).lower() not in ("0x14c", "0x8664"):
        out["limitations"].append(
            f"PE machine type is {machine}; only x86 and x64 are "
            "disassembled. No disassembly attempted rather than "
            "decoding it as the wrong architecture.")
        return out
    is64 = st.get("pe32plus")
    mode = capstone.CS_MODE_64 if is64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)
    md.detail = False
    image_base = _hex(st.get("optional_header", {}).get("image_base"))
    entry_rva = _hex(st.get("optional_header", {}).get("entry_point_rva"))

    sections = [s for s in st.get("sections", [])
                if "x" in s.get("permissions", "")]
    if not sections:
        out["limitations"].append("No executable sections found.")
        return out

    insns: list[dict[str, Any]] = []
    for sec in sections:
        raw_off = _hex(sec["raw_offset"])
        raw_size = _hex(sec["raw_size"])
        vaddr = _hex(sec["virtual_address"])
        code = data[raw_off:raw_off + raw_size]
        base_va = image_base + vaddr
        # Linear sweep with byte-level resync: Capstone stops at the first
        # undecodable byte; we record the gap and resume at the next byte,
        # so data islands inside code don't end coverage for the section.
        pos = 0
        undecoded = 0
        while pos < len(code) and len(insns) < max_instructions:
            chunk = code[pos:]
            decoded_here = 0
            for ins in md.disasm(chunk, base_va + pos):
                insns.append({
                    "va": f"0x{ins.address:x}",
                    "rva": f"0x{ins.address - image_base:x}",
                    "file_offset": f"0x{raw_off + (ins.address - base_va):x}",
                    "bytes": ins.bytes.hex(),
                    "mnemonic": ins.mnemonic,
                    "operands": ins.op_str,
                    "size": ins.size,
                    "section": sec["name"],
                })
                decoded_here = ins.address + ins.size - base_va - pos
                if len(insns) >= max_instructions:
                    break
            if decoded_here == 0:
                # The byte at pos starts nothing decodable; skip and resync.
                pos += 1
                undecoded += 1
                continue
            consumed = decoded_here
            if consumed >= len(chunk):
                break
            # Skip the single undecodable byte and resync.
            pos += consumed + 1
            undecoded += 1
        if undecoded:
            out["limitations"].append(
                f"Section {sec['name']}: {undecoded} of {len(code)} bytes "
                f"could not be decoded as instructions; these regions may be "
                f"data, padding or anti-disassembly. Coverage is not complete.")

    if len(insns) >= max_instructions:
        out["limitations"].append(
            f"Stopped at the {max_instructions} instruction limit; later "
            f"code was not disassembled. Coverage is incomplete.")
    out["instruction_count"] = len(insns)

    # Candidate functions: targets of direct calls + function prologues.
    call_targets: dict[int, list[int]] = {}
    for i, ins in enumerate(insns):
        if ins["mnemonic"] == "call":
            ops = ins["operands"].split()
            if ops and ops[0].startswith("0x"):
                try:
                    tgt = int(ops[0], 16)
                except ValueError:
                    continue
                call_targets.setdefault(tgt, []).append(int(ins["va"], 16))

    addr_set = {int(i["va"], 16) for i in insns}
    candidates = []
    for tgt, sources in sorted(call_targets.items()):
        if tgt in addr_set:
            candidates.append({
                "va": f"0x{tgt:x}",
                "kind": "call_target",
                "candidate": True,
                "note": "Heuristic function start (direct call target). Not a "
                        "guaranteed function boundary.",
                "called_from": [f"0x{s:x}" for s in sources[:20]],
            })
    for ins in insns:
        if ins["mnemonic"] == "push" and ins["operands"] in ("ebp", "rbp"):
            va = int(ins["va"], 16)
            if not any(c["va"] == ins["va"] for c in candidates):
                candidates.append({
                    "va": ins["va"], "kind": "prologue", "candidate": True,
                    "note": "Heuristic function start (frame prologue). Not a "
                            "guaranteed function boundary.",
                    "called_from": [],
                })
    if entry_rva:
        entry_va = image_base + entry_rva
        if entry_va in addr_set:
            candidates.insert(0, {
                "va": f"0x{entry_va:x}", "kind": "entry_point",
                "candidate": False,
                "note": "Declared entry point from the PE optional header.",
                "called_from": [],
            })
    candidates.sort(key=lambda c: int(c["va"], 16))
    out["functions"] = candidates

    # Direct xrefs: call/jmp targets between known addresses.
    for ins in insns:
        if ins["mnemonic"].startswith(("j", "call")):
            ops = ins["operands"].split()
            if ops and ops[0].startswith("0x"):
                try:
                    tgt = int(ops[0], 16)
                except ValueError:
                    continue
                if tgt in addr_set:
                    out["xrefs"].append({
                        "from": ins["va"], "to": f"0x{tgt:x}",
                        "type": ins["mnemonic"],
                    })

    # Basic blocks: leaders after branches, at branch targets, at function
    # candidates. Linear-sweep approximation - stated as such.
    leaders: set[int] = set()
    if insns:
        leaders.add(int(insns[0]["va"], 16))
    for idx, ins in enumerate(insns):
        va = int(ins["va"], 16)
        is_branch = ins["mnemonic"].startswith(("j", "call", "ret"))
        if is_branch and idx + 1 < len(insns):
            leaders.add(int(insns[idx + 1]["va"], 16))
        ops = ins["operands"].split()
        if is_branch and ops and ops[0].startswith("0x"):
            try:
                tgt = int(ops[0], 16)
                if tgt in addr_set:
                    leaders.add(tgt)
            except ValueError:
                pass
    blocks = []
    sorted_leaders = sorted(leaders)
    sorted_insns = sorted(insns, key=lambda x: int(x["va"], 16))
    insn_vas = [int(x["va"], 16) for x in sorted_insns]
    import bisect
    for i, start in enumerate(sorted_leaders):
        end = sorted_leaders[i + 1] if i + 1 < len(sorted_leaders) else None
        lo = bisect.bisect_left(insn_vas, start)
        hi = bisect.bisect_left(insn_vas, end) if end is not None else len(insn_vas)
        if hi > lo:
            blocks.append({
                "start": f"0x{start:x}",
                "end": sorted_insns[hi - 1]["va"],
                "instruction_count": hi - lo,
            })
    out["basic_blocks"] = blocks
    out["limitations"].append(
        "Basic blocks come from linear sweep with branch-target leaders; "
        "indirect branches are unresolved. This is exploration support, not "
        "a complete CFG.")
    # Store the listing separately: it is large.
    out["_instructions"] = insns
    return out


# ---------------------------------------------------------------- ELF
def _elf_capstone(elf: dict[str, Any]):
    """Capstone arch/mode for an ELF, or (None, reason)."""
    m = elf.get("machine")
    be = elf.get("endian") == "big"
    c = capstone
    if m == "x86":
        return (c.CS_ARCH_X86, c.CS_MODE_32), None
    if m == "x86_64":
        return (c.CS_ARCH_X86, c.CS_MODE_64), None
    if m == "arm":
        return (c.CS_ARCH_ARM, c.CS_MODE_ARM
                | (c.CS_MODE_BIG_ENDIAN if be else 0)), None
    if m == "aarch64":
        return (c.CS_ARCH_ARM64, c.CS_MODE_ARM), None
    if m == "mips":
        mode = c.CS_MODE_32 | (c.CS_MODE_BIG_ENDIAN if be
                               else c.CS_MODE_LITTLE_ENDIAN)
        return (c.CS_ARCH_MIPS, mode), None
    return None, f"architecture {m} is not supported for disassembly"


_CALLS = {"call", "bl", "blx", "jal", "jalr", "bal"}


def elf_disassembly_support(elf: dict[str, Any]) -> tuple[bool, str | None]:
    """Whether this ELF's architecture has a decoder wired in, and why not.

    Public wrapper so the capability report and the disassembler cannot
    disagree about which architectures are supported."""
    cs, why = _elf_capstone(elf)
    return (cs is not None, why)

# A call through the GOT is written by the compiler as a call to a
# rip-relative slot, e.g. `call qword ptr [rip + 0x2f8b]` on x86-64. Only
# that exact form is attributed, and only when the computed slot matches a
# named dynamic relocation; anything else stays unnamed.
_RIP_SLOT = re.compile(r"\[rip ([+-]) 0x([0-9a-fA-F]+)\]")


def attribute_got_calls(insns: list[dict[str, Any]],
                        elf: dict[str, Any]) -> dict[str, int]:
    """Name PLT-less calls from the dynamic relocation table.

    Defensive rules: the slot address must be computed from the instruction
    itself (va + size + displacement), it must match a relocation offset
    exactly, and that relocation must carry a symbol name. A call through a
    register, a computed target, or a slot with no named relocation is
    counted as unresolved and left unnamed.
    """
    slots: dict[int, str] = {}
    for r in elf.get("got_relocs") or []:
        try:
            slots[int(r["offset"], 16)] = r["name"]
        except (KeyError, TypeError, ValueError):
            continue
    resolved = unresolved = 0
    for ins in insns:
        if ins.get("mnemonic") not in _CALLS:
            continue
        if ins.get("callee"):
            continue
        ops = str(ins.get("operands") or "")
        m = _RIP_SLOT.search(ops)
        if not m:
            if "[" in ops or "*" in ops or ops.startswith("r"):
                unresolved += 1
            continue
        disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
        slot = int(ins["va"], 16) + int(ins["size"]) + disp
        name = slots.get(slot)
        if name:
            ins["callee"] = name
            ins["callee_source"] = "got"
            resolved += 1
        else:
            unresolved += 1
    return {"got": resolved, "unresolved_indirect": unresolved}


def _target(ops: str) -> int | None:
    last = ops.split(",")[-1].strip().lstrip("#").strip()
    if last.startswith("0x"):
        try:
            return int(last, 16)
        except ValueError:
            return None
    return None


def _is_branch(mn: str) -> bool:
    return (mn.startswith("j") or mn in _CALLS or mn.startswith("ret")
            or mn in {"b", "bx", "bxj", "cbz", "cbnz", "tbz", "tbnz", "br",
                      "blr", "beq", "bne", "bgt", "blt", "bge", "ble",
                      "beqz", "bnez", "bltz", "bgez", "blez", "bgtz"}
            or (mn.startswith("b.") or (mn.startswith("b") and
                len(mn) <= 4 and mn[1:] in {"eq", "ne", "cs", "cc", "mi",
                "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
                "hs", "lo"})))


def disassemble_elf(data: bytes, max_instructions: int = 200_000
                    ) -> dict[str, Any]:
    """Linear disassembly of executable ELF sections.

    Same document shape as the PE path. Honest limits: ARM Thumb code
    cannot be told from ARM code without mapping symbols (stripped
    binaries have none), so ARM is decoded as ARM mode and Thumb regions
    will decode as garbage or gaps; MIPS delay slots are not modelled;
    functions are heuristic candidates only; there is no recursive CFG
    or pseudo-C for ELF yet.
    """
    from .elf import parse_elf
    elf = parse_elf(data)
    out: dict[str, Any] = {
        "parse_status": elf["status"], "functions": [], "xrefs": [],
        "instructions_artifact_hint": None, "limitations": []}
    if "class" not in elf:
        out["limitations"].append(
            "ELF header unreadable; no disassembly attempted.")
        return out
    out["arch"] = elf["machine"]
    cs, why = _elf_capstone(elf)
    if cs is None:
        out["limitations"].append(
            f"Not disassembled: {why}. Not skipped silently; this arch "
            "has no decoder wired in yet.")
        return out
    md = capstone.Cs(*cs)
    md.detail = False
    secs = [s for s in elf["sections"]
            if "X" in s["flags"] and s["type"] == "PROGBITS" and s["size"]]
    if not secs:
        # Stripped of section headers: fall back to executable segments.
        for seg in elf["segments"]:
            if seg["type"] == "LOAD" and "x" in seg["flags"]:
                secs.append({"name": "LOAD(x)", "addr": seg["vaddr"],
                             "offset": seg["offset"],
                             "size": seg["filesz"]})
        if secs:
            out["limitations"].append(
                "No usable section headers; decoded executable LOAD "
                "segments instead, which may include headers and data.")
    if not secs:
        out["limitations"].append("No executable sections found.")
        return out
    insns: list[dict[str, Any]] = []
    for sec in secs:
        off = int(sec["offset"], 16)
        base = int(sec["addr"], 16)
        code = data[off:off + sec["size"]]
        pos = 0
        undecoded = 0
        step = 4 if elf["machine"] in ("arm", "aarch64", "mips") else 1
        while pos < len(code) and len(insns) < max_instructions:
            got = 0
            for ins in md.disasm(code[pos:], base + pos):
                insns.append({
                    "va": f"0x{ins.address:x}",
                    "rva": f"0x{ins.address - base:x}",
                    "file_offset": f"0x{off + (ins.address - base):x}",
                    "bytes": ins.bytes.hex(),
                    "mnemonic": ins.mnemonic, "operands": ins.op_str,
                    "size": ins.size, "section": sec["name"]})
                got = ins.address + ins.size - base - pos
                if len(insns) >= max_instructions:
                    break
            if got == 0:
                pos += step
                undecoded += step
                continue
            if got >= len(code) - pos:
                break
            pos += got + step
            undecoded += step
        if undecoded:
            out["limitations"].append(
                f"Section {sec['name']}: about {undecoded} of {len(code)} "
                "bytes could not be decoded; they may be data, Thumb code "
                "or padding. Coverage is not complete.")
    if len(insns) >= max_instructions:
        out["limitations"].append(
            f"Stopped at the {max_instructions} instruction limit.")
    out["instruction_count"] = len(insns)
    addr_set = {int(i["va"], 16) for i in insns}
    entry = int(elf["entry"], 16)
    cands: dict[int, dict[str, Any]] = {}
    if entry in addr_set:
        cands[entry] = {"va": f"0x{entry:x}", "kind": "entry_point",
                        "candidate": False,
                        "note": "Declared entry point from the ELF header.",
                        "called_from": []}
    for ins in insns:
        if ins["mnemonic"] in _CALLS:
            t = _target(ins["operands"])
            if t in addr_set:
                c = cands.setdefault(t, {
                    "va": f"0x{t:x}", "kind": "call_target",
                    "candidate": True,
                    "note": "Heuristic function start (direct call "
                            "target). Not a guaranteed function boundary.",
                    "called_from": []})
                if len(c["called_from"]) < 20:
                    c["called_from"].append(ins["va"])
    plt, plt_why = plt_map(elf)
    out["plt_symbolization"] = ({"status": "ok", "stubs": len(plt)}
                                if plt else {"status": "none",
                                             "reason": plt_why})
    if plt_why and not plt:
        out["limitations"].append(f"PLT calls not named: {plt_why}.")
    for va, name in plt.items():
        if va in addr_set and va not in cands:
            cands[va] = {"va": f"0x{va:x}", "kind": "plt_stub",
                         "candidate": False, "name": f"{name}@plt",
                         "note": "PLT stub named from the PLT "
                                 "relocation table.",
                         "called_from": []}
        elif va in cands:
            cands[va]["name"] = f"{name}@plt"
            cands[va]["kind"] = "plt_stub"
            cands[va]["note"] = ("PLT stub named from the PLT relocation "
                                 "table.")
            cands[va]["candidate"] = False
    for ins in insns:
        if ins["mnemonic"] in _CALLS:
            t = _target(ins["operands"])
            if t in plt:
                ins["callee"] = plt[t] + "@plt"
                ins["callee_source"] = "plt"
    attribution = attribute_got_calls(insns, elf)
    attribution["plt"] = len(plt)
    # Symbol-derived boundaries. A defined STT_FUNC symbol is an exact
    # boundary the binary declares about itself, so it outranks a call-target
    # guess and carries the name and size with it. Unwind metadata ranks
    # between the two: the compiler emits an FDE per function, but not every
    # function has one (PLT stubs and hand-written assembly usually do not).
    eh = elf.get("eh_frame") or {}
    for f in eh.get("fdes") or []:
        va = int(f["start"])
        if va not in addr_set:
            continue
        c = cands.setdefault(va, {"va": f"0x{va:x}", "called_from": []})
        if c.get("kind") in (None, "call_target"):
            c["kind"] = "eh_frame"
            c["note"] = ("Function boundary from the .eh_frame unwind "
                          "table (FDE). The compiler emits one per "
                          "function that has unwind info; the size is the "
                          "FDE's address range.")
        c["candidate"] = False
        c["size"] = int(f["size"])
    for s in elf.get("function_symbols") or []:
        va = int(s["addr"], 16)
        if va not in addr_set:
            continue
        c = cands.setdefault(va, {"va": f"0x{va:x}", "called_from": []})
        if c.get("kind") in (None, "call_target", "eh_frame"):
            c["kind"] = "symbol"
            c["note"] = ("Function boundary and name from " +
                          str(s.get("source")) + ".")
        c["candidate"] = False
        c["name"] = c.get("name") or s["name"]
        if s.get("size"):
            c["size"] = s["size"]
    out["functions"] = [cands[k] for k in sorted(cands)]
    sources: dict[str, int] = {}
    for c in out["functions"]:
        sources[c["kind"]] = sources.get(c["kind"], 0) + 1
    out["function_sources"] = sources
    out["call_attribution"] = attribution
    if attribution.get("unresolved_indirect"):
        out["limitations"].append(
            f"{attribution['unresolved_indirect']} indirect call(s) could "
            "not be attributed to an imported name: the target is in a "
            "register, computed, or a GOT slot with no named relocation. "
            "They are counted and left unnamed rather than guessed.")
    if not sources.get("symbol") and not sources.get("eh_frame"):
        out["limitations"].append(
            "No function symbols and no usable .eh_frame: every boundary "
            "here is a call target or a PLT stub, which is a heuristic and "
            "can miss functions that are never called directly.")
    for ins in insns:
        if _is_branch(ins["mnemonic"]):
            t = _target(ins["operands"])
            if t in addr_set:
                out["xrefs"].append({"from": ins["va"], "to": f"0x{t:x}",
                                     "type": ins["mnemonic"]})
    leaders: set[int] = set()
    if insns:
        leaders.add(int(insns[0]["va"], 16))
    for idx, ins in enumerate(insns):
        if _is_branch(ins["mnemonic"]):
            if idx + 1 < len(insns):
                leaders.add(int(insns[idx + 1]["va"], 16))
            t = _target(ins["operands"])
            if t in addr_set:
                leaders.add(t)
    for f in cands:
        leaders.add(f)
    import bisect
    ordered = sorted(insns, key=lambda x: int(x["va"], 16))
    vas = [int(x["va"], 16) for x in ordered]
    sl = sorted(leaders)
    blocks = []
    for i, start in enumerate(sl):
        lo = bisect.bisect_left(vas, start)
        hi = bisect.bisect_left(vas, sl[i + 1]) if i + 1 < len(sl) \
            else len(vas)
        if hi > lo:
            blocks.append({"start": f"0x{start:x}",
                           "end": ordered[hi - 1]["va"],
                           "instruction_count": hi - lo})
    out["basic_blocks"] = blocks
    out["limitations"].append(
        "Linear sweep with branch-target leaders; indirect branches and "
        "PLT/GOT calls are unresolved. Exploration support, not a CFG. "
        "No recursive disassembly: pseudo-C lifts this listing at stage 2, "
        "but its function boundaries come from declared function symbols "
        "where the binary has them and from call targets otherwise.")
    out["_instructions"] = insns
    return out


_UNCOND = {"jmp", "b", "j"}
_TERMINAL = {"bx", "br", "jr", "bxj", "eret", "iret", "hlt", "ud2"}


def elf_cfg(data: bytes, max_instructions: int = 200_000) -> dict[str, Any]:
    """CFG-shaped artifact for an ELF from the linear sweep, so the GUI's
    code workspace has something to show. NOT a recursive CFG: blocks come
    from linear decoding, functions are call-target heuristics, indirect
    jumps and PLT calls have no out-edges. Labelled as such in the output.
    """
    lin = disassemble_elf(data, max_instructions)
    insns = lin.pop("_instructions", [])
    limits = list(lin.get("limitations", []))
    if not insns:
        return {"blocks": [], "edges": [], "functions": [],
                "jump_tables": [], "coverage": {}, "seeding": {},
                "limitations": limits}
    by_va = {int(i["va"], 16): i for i in insns}
    order = sorted(by_va)
    block_starts = sorted(int(b["start"], 16) for b in lin["basic_blocks"])
    blocks: dict[int, dict[str, Any]] = {}
    import bisect
    for k, st in enumerate(block_starts):
        end_i = block_starts[k + 1] if k + 1 < len(block_starts) else None
        lo = bisect.bisect_left(order, st)
        hi = bisect.bisect_left(order, end_i) if end_i is not None \
            else len(order)
        body = [by_va[v] for v in order[lo:hi]]
        if not body:
            continue
        blocks[st] = {
            "start": f"0x{st:x}", "end": body[-1]["va"],
            "instruction_count": len(body),
            "instructions": [{"va": x["va"], "bytes": x["bytes"],
                              "mnemonic": x["mnemonic"],
                              "operands": x["operands"],
                              **({"callee": x["callee"]}
                                 if "callee" in x else {}),
                              **({"callee_source": x["callee_source"]}
                                 if "callee_source" in x else {})}
                             for x in body]}
    edges: list[dict[str, str]] = []
    starts = sorted(blocks)
    for k, st in enumerate(starts):
        last = blocks[st]["instructions"][-1]
        mn = last["mnemonic"]
        tgt = _target(last["operands"])
        nxt = starts[k + 1] if k + 1 < len(starts) else None
        contiguous = (nxt is not None and
                      nxt == int(last["va"], 16) + len(bytes.fromhex(
                          last["bytes"])))

        def e(to, kind, label=None):
            row = {"from": f"0x{st:x}", "to": f"0x{to:x}",
                   "type": kind}
            if label:
                row["callee"] = label
            edges.append(row)
        if mn in _CALLS:
            if tgt in blocks:
                e(tgt, "call", last.get("callee"))
            if contiguous:
                e(nxt, "fallthrough")
        elif mn in _UNCOND:
            if tgt in blocks:
                e(tgt, "jump")
        elif mn.startswith("ret") or mn in _TERMINAL:
            pass
        elif _is_branch(mn):
            if tgt in blocks:
                e(tgt, "cond_true")
            if contiguous:
                e(nxt, "cond_false")
        elif contiguous:
            e(nxt, "fallthrough")
    # A call that names an import has no body in this file, so there is no
    # block to draw an edge to. Listing it on the block keeps the fact
    # visible instead of dropping it between an edge and a limitation.
    for st, b in blocks.items():
        ext = []
        for x in b["instructions"]:
            name = x.get("callee")
            if not name:
                continue
            t = _target(x.get("operands") or "")
            if t is not None and t in blocks:
                continue
            ext.append({"name": name,
                        "source": x.get("callee_source", "direct"),
                        "va": x["va"]})
        if ext:
            b["external_calls"] = ext
    n_ext = sum(len(b.get("external_calls") or []) for b in blocks.values())
    if n_ext:
        limits.append(
            f"{n_ext} call(s) resolve to an imported name that has no body "
            "in this file; they are listed on their block as external "
            "calls rather than drawn as edges.")
    # Control flow that is not resolved statically gets no edge and is
    # marked on the block, so a reader can tell "no edge" apart from "edge
    # we could not work out" without opening the evidence panel.
    out_from = {e["from"] for e in edges}
    unresolved = 0
    for st, b in blocks.items():
        last = b["instructions"][-1]
        mn = last["mnemonic"]
        if mn.startswith("ret") or mn in _TERMINAL or mn == "nop":
            continue
        if mn not in _CALLS and not _is_branch(mn):
            continue
        if f"0x{st:x}" in out_from:
            continue
        b["unresolved_control_flow"] = True
        unresolved += 1
    if unresolved:
        limits.append(
            f"{unresolved} block(s) end in a branch or call whose target is "
            "not resolved statically (indirect, computed, or outside the "
            "decoded sections). Each is marked unresolved_control_flow and "
            "carries no edge rather than a guessed one.")
    funcs = sorted(lin["functions"], key=lambda f: int(f["va"], 16))
    fstarts = [int(f["va"], 16) for f in funcs]
    out_funcs = []
    for k, f in enumerate(funcs):
        lo = fstarts[k]
        hi = fstarts[k + 1] if k + 1 < len(funcs) else 1 << 64
        boundary = "next_function_start"
        size = int(f.get("size") or 0)
        if size > 0 and lo + size <= hi:
            # A declared symbol size is the binary's own statement about
            # where this function ends; prefer it over the next start.
            hi = lo + size
            boundary = "symbol_size"
        out_funcs.append({
            **f, "boundary": boundary,
            "blocks": [f"0x{s:x}" for s in starts if lo <= s < hi]})
    covered = {b for f in out_funcs for b in f["blocks"]}
    orphans = [s for s in starts if f"0x{s:x}" not in covered]
    # A block outside every boundary is only ever re-attributed on metadata:
    # exactly one .eh_frame range must cover it. No guessing from proximity.
    if orphans:
        from .elf import parse_elf as _parse_elf
        eh = _parse_elf(data).get("eh_frame") or {}
        fdes = [(int(f["start"]), int(f["size"]))
                for f in eh.get("fdes") or []]
        by_va = {int(f["va"], 16): f for f in out_funcs}
        moved = 0
        still = []
        for s in orphans:
            covers = [(a, n) for a, n in fdes if a <= s < a + n]
            fn = by_va.get(covers[0][0]) if len(covers) == 1 else None
            if fn is not None:
                fn["blocks"].append(f"0x{s:x}")
                fn["boundary"] = "eh_frame_range"
                moved += 1
            else:
                still.append(s)
        orphans = still
        if moved:
            limits.append(
                f"{moved} block(s) outside every function boundary were "
                "attributed using the single .eh_frame range that covers "
                "them. Blocks covered by no range, or by more than one, "
                "stay unattributed.")
    if orphans:
        limits.append(
            f"{len(orphans)} basic block(s) sit outside every function "
            "boundary and no unwind range covers them (padding, data "
            "decoded as code, or code reachable only through an indirect "
            "branch). They are kept in the block list and are not "
            "attributed to a function.")
    limits.append(
        "GUI graph for ELF is built from the linear sweep: a function's "
        "blocks are the ones inside its declared symbol size when it has "
        "one, otherwise the range up to the next function start; indirect "
        "branches, PLT stubs and returns have no out-edges. Not a "
        "recursive CFG.")
    # Reachability is a separate measure from the sweep, and only runs from
    # a root the file declares. A shared object declares no entry point, so
    # there is nothing defensible to walk from and it says so.
    from .elf import parse_elf as _parse_elf2
    _elf = _parse_elf2(data)
    entry_va = int(_elf.get("entry") or "0x0", 16)
    if not entry_va:
        reach: dict[str, Any] = {
            "mode": "not_applicable",
            "reason": ("the ELF declares no entry point (shared object or "
                       "relocatable object), so there is no root to walk "
                       "from"),
            "reached_blocks": None,
            "decoded_blocks": len(blocks),
            "note": ("Reachability is not reported for a file with no "
                     "entry point. The decoded figures above still apply."),
        }
        limits.append(
            "No entry point: reachability was not measured, only decoding. "
            "A shared object is not walked as if it were an executable.")
    else:
        reach = direct_reachability([blocks[s] for s in starts], edges,
                                    [f"0x{entry_va:x}"])
        if reach["reached_blocks"] == 0:
            reach["reason"] = ("the declared entry point is not the start "
                               "of a decoded block")
            limits.append(
                "The entry point is not a decoded block start, so "
                "reachability could not be measured from it.")
        elif reach["frontier_unresolved_blocks"]:
            limits.append(
                f"{reach['frontier_unresolved_blocks']} reached block(s) "
                "end in an unresolved branch or call: reachability past "
                "them is undecided. The linear sweep may still decode "
                "those bytes, and decoding is reported separately from "
                "reaching.")
    # Second, separately labelled measure: what is reachable from the entry
    # points the file declares for its own functions. A dynamically linked
    # executable's _start reaches almost nothing by direct edges, because the
    # loader calls main; this measure answers the other fair question without
    # pretending it is reachability from the entry point.
    fn_roots = [f["va"] for f in out_funcs][:5000]
    if fn_roots:
        reach_fn = direct_reachability([blocks[s] for s in starts], edges,
                                       fn_roots)
        reach_fn["mode"] = "direct_edges_from_declared_functions"
        reach_fn["note"] = (
            "Reachability over direct edges from the entry points this file "
            "declares for its own functions (symbols and unwind ranges). It "
            "is not reachability from the program entry point, and it does "
            "not follow anything through an unresolved branch.")
        if reach["mode"] == "direct_edges":
            reach["from_declared_functions"] = reach_fn
        else:
            reach["from_declared_functions"] = reach_fn
    return {"blocks": [blocks[s] for s in starts], "edges": edges,
            "functions": out_funcs, "jump_tables": [],
            "unresolved_control_flow_blocks": unresolved,
            "coverage": _linear_coverage(data, insns),
            "reachability": reach,
            "seeding": {"entry": lin.get("arch")},
            "limitations": limits}


def direct_reachability(blocks: list[dict[str, Any]],
                        edges: list[dict[str, Any]],
                        roots: list[str], cap: int = 200_000
                        ) -> dict[str, Any]:
    """Blocks reachable from the roots over direct edges only.

    A separate measure from the linear sweep: the sweep says what was
    decoded, this says what a walk from the declared entry point actually
    reaches. It never leaves the block list, never follows an unresolved
    branch, and stops at a cap it reports. A root that is not a decoded
    block yields no traversal rather than a nearest guess.
    """
    index = {b["start"]: b for b in blocks}
    succ: dict[str, list[str]] = {}
    for e in edges:
        succ.setdefault(e["from"], []).append(e["to"])
    seen: set[str] = set()
    stack = [r for r in roots if r in index]
    truncated = False
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        if len(seen) >= cap:
            truncated = True
            break
        seen.add(cur)
        for nxt in succ.get(cur, ()):
            if nxt in index and nxt not in seen:
                stack.append(nxt)

    def _insn_bytes(block: dict[str, Any]) -> int:
        return sum(len(bytes.fromhex(str(i.get("bytes") or "")))
                   for i in block.get("instructions") or [])

    decoded_insn_bytes = sum(_insn_bytes(b) for b in blocks)
    reached_insn_bytes = sum(_insn_bytes(index[s]) for s in seen)
    frontier = [s for s in seen if index[s].get("unresolved_control_flow")]
    return {
        "mode": "direct_edges",
        "roots": roots,
        "reached_blocks": len(seen),
        "decoded_blocks": len(blocks),
        "reached_instruction_bytes": reached_insn_bytes,
        "decoded_instruction_bytes": decoded_insn_bytes,
        "frontier_unresolved_blocks": len(frontier),
        "truncated": truncated,
        "note": ("Reachability over direct edges only, rooted at the "
                 "declared entry point. Blocks behind an indirect branch "
                 "are not reached and are counted on the frontier, not "
                 "guessed. Decoded bytes come from the linear sweep and are "
                 "a different measure."),
    }


def _linear_coverage(data: bytes, insns: list) -> dict[str, Any]:
    """Decoded fraction of executable-section bytes. Linear sweep decodes
    everything it can, so this is NOT reachability: data inside code
    sections is counted as decoded."""
    """Decoded fraction of executable-section bytes. Linear sweep decodes
    everything it can, so this is NOT reachability: data inside code
    sections is counted as decoded."""
    from .elf import parse_elf
    secs = [s for s in parse_elf(data).get("sections", [])
            if "X" in str(s.get("flags", "")) and s.get("size")]
    total = sum(s["size"] for s in secs)
    spans = [(int(s["addr"], 16), int(s["addr"], 16) + s["size"])
             for s in secs]
    got = 0
    for i in insns:
        va = int(i["va"], 16)
        n = len(i["bytes"].replace(" ", "")) // 2
        if any(lo <= va < hi for lo, hi in spans):
            got += n
    return {
        "mode": "linear_sweep", "instructions": len(insns),
        "executable_bytes": total, "reached_bytes": min(got, total),
        "reached_fraction": round(min(got, total) / total, 4)
        if total else 0.0,
        "note": "Linear sweep: bytes decoded as instructions in "
                "executable sections. This is not recursive reachability; "
                "data embedded in code is counted as decoded."}


_PLT_LAYOUT = {  # arch -> (header bytes, entry bytes) for a classic .plt
    "arm": (20, 12), "x86": (16, 16), "x86_64": (16, 16),
    "aarch64": (32, 16),
}


def plt_map(elf: dict[str, Any]) -> tuple[dict[int, str], str | None]:
    """Map PLT stub virtual addresses to imported symbol names.

    Uses the standard layouts: .plt.sec (no header, 16-byte entries) or a
    classic .plt (header + fixed-size entries), where stub i belongs to
    the i-th PLT relocation. The mapping is only returned when the stub
    count equals the relocation count; otherwise it is refused with a
    reason and nothing is guessed. MIPS and unknown layouts are not
    supported."""
    relocs = elf.get("plt_relocs") or []
    if not relocs:
        return {}, "no PLT relocations (static binary or stripped layout)"
    secs = {s["name"]: s for s in elf.get("sections", [])}
    arch = elf.get("machine")
    if arch not in _PLT_LAYOUT:
        return {}, f"PLT layout for {arch} is not supported"
    sec = secs.get(".plt.sec")
    if sec:
        start, ent = int(sec["addr"], 16), 16
        count = sec["size"] // ent
    elif ".plt" in secs:
        sec = secs[".plt"]
        hdr, ent = _PLT_LAYOUT[arch]
        start = int(sec["addr"], 16) + hdr
        count = (sec["size"] - hdr) // ent
    else:
        return {}, "no .plt section"
    if count != len(relocs):
        return {}, (f"PLT stub count {count} does not match relocation "
                    f"count {len(relocs)}; not symbolized")
    return {start + i * ent: r["name"] for i, r in enumerate(relocs)
            if r["name"]}, None

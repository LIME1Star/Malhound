"""Capstone-backed disassembly workspace data (PRD section 9).

Produces instruction listings for executable sections, candidate function
starts (documented heuristics, always marked as candidates), direct
cross-references, and basic blocks for control-flow exploration. Uncertainty
is explicit: heuristic function boundaries are never presented as guaranteed.
"""
from __future__ import annotations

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
    out["functions"] = [cands[k] for k in sorted(cands)]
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
        "No recursive disassembly or pseudo-C for ELF yet.")
    out["_instructions"] = insns
    return out

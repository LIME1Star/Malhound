"""ELF reader (static only, pure Python, bounds-checked).

Reads headers, segments, sections, dynamic needs, dynamic symbols and
section entropy from the file bytes. Nothing is executed or loaded.

Honest limits:
- Every read is bounds-checked; a truncated or malformed field yields an
  anomaly and a partial result, never an exception and never a guess.
- Stripped binaries have no symbol names for local functions; that is
  reported, not papered over.
- Packing is only flagged from signatures and structure (UPX magic, no
  section headers, entropy), which are indicators, not proof.
"""
from __future__ import annotations

import math
import struct
from typing import Any

MACHINES = {
    0x03: "x86", 0x3E: "x86_64", 0x28: "arm", 0xB7: "aarch64",
    0x08: "mips", 0x14: "ppc", 0x15: "ppc64", 0x16: "s390",
    0x2A: "superh", 0x2B: "sparc", 0x32: "ia64", 0xF3: "riscv",
    0x5E: "xtensa", 0xA4: "hexagon", 0x102: "loongarch",
}
ETYPES = {0: "none", 1: "rel", 2: "exec", 3: "dyn", 4: "core"}
OSABI = {0: "sysv", 1: "hpux", 2: "netbsd", 3: "gnu", 6: "solaris",
         9: "freebsd", 12: "openbsd", 97: "arm"}
SHT = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA",
       5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL",
       11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY",
       0x6FFFFFF6: "GNU_HASH", 0x6FFFFFFF: "VERSYM"}
PT = {1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 6: "PHDR",
      7: "TLS", 0x6474E550: "GNU_EH_FRAME", 0x6474E551: "GNU_STACK",
      0x6474E552: "GNU_RELRO"}

MAX_SECTIONS = 4096
MAX_SEGMENTS = 4096
MAX_SYMBOLS = 20000
MAX_FUNCTION_SYMBOLS = 20000


def _entropy(b: bytes) -> float:
    if not b:
        return 0.0
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    n = len(b)
    return round(-sum(c / n * math.log2(c / n) for c in counts if c), 3)


def _cstr(blob: bytes, off: int) -> str:
    if off < 0 or off >= len(blob):
        return ""
    end = blob.find(b"\0", off)
    if end < 0:
        end = len(blob)
    return blob[off:end].decode("latin-1")


def _flags(f: int) -> str:
    return "".join(c for bit, c in ((4, "r"), (2, "w"), (1, "x"))
                   if f & bit) or "-"


def _sflags(f: int) -> str:
    return "".join(c for bit, c in ((2, "A"), (1, "W"), (4, "X"))
                   if f & bit)


# .eh_frame encodings. Only the formats a compiler actually emits are
# decoded; anything else stops the walk with a stated reason instead of
# producing a guessed address.
_EH_FMT_SIZE = {0x00: None, 0x02: 2, 0x03: 4, 0x04: 8,
                0x0A: 2, 0x0B: 4, 0x0C: 8}


def _uleb(data: bytes, off: int, end: int) -> tuple[int | None, int]:
    val = shift = 0
    while off < end:
        b = data[off]
        off += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, off
        shift += 7
        if shift > 63:
            return None, off
    return None, off


def _eh_read(data: bytes, off: int, enc: int, is64: bool,
             end: int) -> tuple[int | None, int]:
    """Read one encoded pointer. Returns (None, off) for an encoding this
    parser does not implement, so the caller can stop rather than guess."""
    fmt = enc & 0x0F
    if fmt == 0xFF:  # DW_EH_PE_omit
        return None, off
    size = _EH_FMT_SIZE.get(fmt, "?")
    if size == "?":
        return None, off
    if size is None:
        size = 8 if is64 else 4
    if off + size > end:
        return None, off
    signed = fmt in (0x09, 0x0A, 0x0B, 0x0C)
    val = int.from_bytes(data[off:off + size],
                         "little" if True else "little", signed=signed)
    field_off = off
    off += size
    if (enc & 0x70) == 0x10:  # DW_EH_PE_pcrel
        val += field_off
    elif (enc & 0x70) not in (0x00,):
        return None, field_off  # datarel/textrel/funcrel/indirect: unsupported
    return val, off


def parse_eh_frame(data: bytes, sec: dict[str, Any], is64: bool,
                   limit: int = 100000) -> dict[str, Any]:
    """Function ranges from .eh_frame, defensively bounded.

    A CIE/FDE walk over the section. Every read is bounds-checked, record
    counts and lengths are capped, and any structure this parser does not
    implement (64-bit lengths, unknown encodings, augmentation it cannot
    skip) stops the walk with a stated reason and keeps what was already
    read. It never raises and never invents an address: an FDE whose range
    is zero or outside the file is dropped and counted.
    """
    out: dict[str, Any] = {"status": "ok", "fdes": [],
                           "dropped": 0, "limitations": []}
    off = int(sec["offset"], 16)
    size = int(sec["size"])
    end = min(off + size, len(data))
    if off >= end:
        out["status"] = "absent"
        out["limitations"].append(".eh_frame section is empty.")
        return out
    cies: dict[int, int] = {}
    pos = off
    try:
        while pos + 4 <= end:
            if len(out["fdes"]) >= limit:
                out["limitations"].append(
                    f"Stopped at the {limit}-entry cap; later FDEs are not "
                    "listed, so function boundaries past this point are "
                    "missing. Ubuntu 26.04's ls (uutils coreutils, one "
                    "11.5 MB Rust multicall binary) is the kind of file "
                    "that reaches it.")
                out["status"] = "partial"
                break
            rec = pos
            length = int.from_bytes(data[pos:pos + 4], "little")
            if length == 0:
                break  # terminator
            if length == 0xFFFFFFFF:
                out["limitations"].append(
                    f"64-bit record length at offset {hex(rec)} is not "
                    "supported; stopped there.")
                out["status"] = "partial"
                break
            body = pos + 4
            rec_end = body + length
            if rec_end > end:
                out["limitations"].append(
                    f"Record at offset {hex(rec)} claims {length} bytes, "
                    "which runs past the section; stopped there.")
                out["status"] = "partial"
                break
            if body + 4 > rec_end:
                out["limitations"].append(
                    f"Record at offset {hex(rec)} is too short to hold a "
                    "CIE pointer; stopped there.")
                out["status"] = "partial"
                break
            cie_id = int.from_bytes(data[body:body + 4], "little")
            if cie_id == 0:
                # CIE: version, augmentation, alignments, return register,
                # and (for 'z') the augmentation data holding the FDE
                # pointer encoding.
                p = body + 4
                version = data[p] if p < rec_end else None
                p += 1
                aug_end = data.find(b"\0", p, rec_end)
                aug = (data[p:aug_end].decode("latin-1")
                       if aug_end >= 0 else "")
                if aug_end < 0:
                    out["limitations"].append(
                        f"CIE at {hex(rec)} has no terminated augmentation "
                        "string; stopped there.")
                    out["status"] = "partial"
                    break
                p = aug_end + 1
                _code_align, p = _uleb(data, p, rec_end)
                _data_align, p = _uleb(data, p, rec_end)
                if version == 1:
                    p += 1  # return address register is a byte in v1
                else:
                    _ret, p = _uleb(data, p, rec_end)
                enc = 0x00
                if aug.startswith("z"):
                    aug_len, p = _uleb(data, p, rec_end)
                    aug_data_end = (p + aug_len) if aug_len is not None \
                        else rec_end
                    q = p
                    for ch in aug[1:]:
                        if ch == "R":
                            if q < aug_data_end:
                                enc = data[q]
                                q += 1
                        elif ch == "P":
                            if q < aug_data_end:
                                personality_enc = data[q]
                                q += 1
                                _v, q2 = _eh_read(data, q, personality_enc,
                                                  is64, aug_data_end)
                                if q2 == q:
                                    out["limitations"].append(
                                        "CIE personality encoding is not "
                                        "supported; stopped there.")
                                    out["status"] = "partial"
                                    return out
                                q = q2
                        elif ch == "L":
                            q += 1
                        elif ch == "S":
                            continue
                        else:
                            out["limitations"].append(
                                f"CIE augmentation '{aug}' is not "
                                "supported; stopped there.")
                            out["status"] = "partial"
                            return out
                cies[rec] = enc
                # Some producers make the FDE's CIE pointer relative to
                # the CIE's id field rather than its length field. Accept
                # both offsets for the same CIE instead of failing on a
                # one-word difference.
                cies[body] = enc
            else:
                cie_rec = (body + 4) - cie_id
                if cie_rec not in cies:
                    out["limitations"].append(
                        f"FDE at {hex(rec)} points at a CIE "
                        f"({hex(cie_rec)}) that was not read; stopped "
                        "there.")
                    out["status"] = "partial"
                    break
                p = body + 4
                start, p2 = _eh_read(data, p, cies[cie_rec], is64, rec_end)
                if start is None or p2 == p:
                    out["limitations"].append(
                        "FDE initial-location encoding is not supported; "
                        "stopped there.")
                    out["status"] = "partial"
                    break
                rng, p3 = _eh_read(data, p2, cies[cie_rec] & 0x0F,
                                   is64, rec_end)
                if rng is None or p3 == p2 or rng <= 0:
                    out["dropped"] += 1
                elif start < 0 or start >= len(data) + (1 << 32):
                    out["dropped"] += 1
                else:
                    out["fdes"].append({"start": start, "size": rng})
            pos = rec_end
    except Exception as exc:  # never let malformed metadata escape
        out["limitations"].append(
            f"Stopped after an unexpected record shape: "
            f"{type(exc).__name__}: {exc}")
        out["status"] = "partial"
    if not out["fdes"] and out["status"] == "ok":
        out["status"] = "absent"
        out["limitations"].append(
            "No usable FDEs in .eh_frame; function boundaries are not "
            "available from unwind metadata.")
    if out["dropped"]:
        out["limitations"].append(
            f"{out['dropped']} FDE(s) had no usable range and were dropped "
            "rather than used as a boundary.")
    return out


def parse_elf(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"status": "ok", "anomalies": [],
                           "limitations": []}
    an = out["anomalies"]

    def anomaly(sev: str, msg: str, off: int | None = None) -> None:
        an.append({"severity": sev, "message": msg,
                   **({"offset": hex(off)} if off is not None else {})})

    if data[:4] != b"\x7fELF":
        out["status"] = "not_elf"
        anomaly("error", "Missing ELF magic.", 0)
        return out
    if len(data) < 16:
        out["status"] = "truncated"
        anomaly("error", "File shorter than the ELF identification.", 0)
        return out
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        out["status"] = "unsupported"
        anomaly("error", f"Invalid ELF class/data byte ({ei_class}/{ei_data}).", 4)
        return out
    is64 = ei_class == 2
    e = "<" if ei_data == 1 else ">"
    hsize = 64 if is64 else 52
    if len(data) < hsize:
        out["status"] = "truncated"
        anomaly("error", "File shorter than the ELF header.", 0)
        return out
    if is64:
        (etype, machine, _ver, entry, phoff, shoff, flags, _ehs, phentsize,
         phnum, shentsize, shnum, shstrndx) = struct.unpack_from(
            e + "HHIQQQIHHHHHH", data, 16)
    else:
        (etype, machine, _ver, entry, phoff, shoff, flags, _ehs, phentsize,
         phnum, shentsize, shnum, shstrndx) = struct.unpack_from(
            e + "HHIIIIIHHHHHH", data, 16)
    out.update({
        "class": 64 if is64 else 32,
        "endian": "little" if ei_data == 1 else "big",
        "osabi": OSABI.get(data[7], f"unknown({data[7]})"),
        "type": ETYPES.get(etype, f"unknown({etype})"),
        "machine": MACHINES.get(machine, f"unknown({machine:#x})"),
        "machine_id": machine,
        "entry": hex(entry),
        "flags": hex(flags),
        "size": len(data),
    })
    if machine not in MACHINES:
        anomaly("warning", f"Unrecognized machine id {machine:#x}.", 18)

    # Program headers.
    segments: list[dict[str, Any]] = []
    interp = None
    dyn_seg = None
    if phoff and phnum:
        need = 56 if is64 else 32
        if phentsize < need:
            anomaly("error", f"Program header entry size {phentsize} too small.", 0)
        elif phnum > MAX_SEGMENTS:
            anomaly("error", f"Implausible program header count {phnum}.", 0)
        else:
            for i in range(phnum):
                o = phoff + i * phentsize
                if o + need > len(data):
                    anomaly("error", "Program header table runs past end of file.", o)
                    break
                if is64:
                    p_type, p_flags, p_off, p_va, _pa, p_fsz, p_msz, _al = \
                        struct.unpack_from(e + "IIQQQQQQ", data, o)
                else:
                    p_type, p_off, p_va, _pa, p_fsz, p_msz, p_flags, _al = \
                        struct.unpack_from(e + "IIIIIIII", data, o)
                segments.append({
                    "type": PT.get(p_type, f"{p_type:#x}"),
                    "flags": _flags(p_flags), "offset": hex(p_off),
                    "vaddr": hex(p_va), "filesz": p_fsz, "memsz": p_msz})
                if p_off + p_fsz > len(data):
                    anomaly("warning", f"Segment {i} ({PT.get(p_type, p_type)}) "
                            "extends past end of file.", o)
                if p_type == 3 and p_off < len(data):
                    interp = _cstr(data[p_off:p_off + min(p_fsz, 4096)], 0)
                if p_type == 2:
                    dyn_seg = (p_off, p_fsz)
                if p_flags & 3 == 3 and p_type == 1:
                    anomaly("warning", f"Segment {i} is writable and "
                            "executable.", o)
    out["segments"] = segments
    out["interpreter"] = interp

    # Section headers.
    sections: list[dict[str, Any]] = []
    raw_secs: list[tuple[int, int, int, int, int, int, int]] = []
    if shoff and shnum:
        need = 64 if is64 else 40
        if shentsize < need:
            anomaly("error", f"Section header entry size {shentsize} too small.", 0)
        elif shnum > MAX_SECTIONS:
            anomaly("error", f"Implausible section header count {shnum}.", 0)
        else:
            for i in range(shnum):
                o = shoff + i * shentsize
                if o + need > len(data):
                    anomaly("error", "Section header table runs past end of file.", o)
                    break
                if is64:
                    (n, t, fl, addr, off, sz, link, info, _al, _es) = \
                        struct.unpack_from(e + "IIQQQQIIQQ", data, o)
                else:
                    (n, t, fl, addr, off, sz, link, info, _al, _es) = \
                        struct.unpack_from(e + "IIIIIIIIII", data, o)
                raw_secs.append((n, t, fl, addr, off, sz, link))
                _ = info
    else:
        out["limitations"].append(
            "No section headers; sections are stripped or the file is "
            "packed or hand-crafted. Segments are the only layout source.")
        anomaly("warning", "No section header table.")

    shstr = b""
    if raw_secs and 0 < shstrndx < len(raw_secs):
        _n, t, _f, _a, off, sz, _l = raw_secs[shstrndx]
        if t == 3 and off <= len(data):
            shstr = data[off:off + sz]
    for i, (n, t, fl, addr, off, sz, link) in enumerate(raw_secs):
        body = b""
        trunc = False
        if t != 8 and t != 0:
            body = data[off:off + sz] if off <= len(data) else b""
            trunc = off + sz > len(data)
            if trunc:
                anomaly("warning", f"Section {i} extends past end of file.")
        sections.append({
            "index": i, "name": _cstr(shstr, n), "type": SHT.get(t, f"{t:#x}"),
            "addr": hex(addr), "offset": hex(off), "size": sz,
            "flags": _sflags(fl),
            "entropy": _entropy(body) if body else None,
            "truncated": trunc})
        if (fl & 1) and (fl & 4):
            anomaly("warning", f"Section {_cstr(shstr, n) or i} is writable "
                    "and executable.")
    out["sections"] = sections

    # Dynamic section: needed libraries.
    def sec_by_index(i: int):
        return raw_secs[i] if 0 <= i < len(raw_secs) else None

    needed: list[str] = []
    dyn_secs = [s for s in raw_secs if s[1] == 6]
    dyn_ranges = [(s[4], s[5], s[6]) for s in dyn_secs]
    if not dyn_ranges and dyn_seg:
        dyn_ranges = [(dyn_seg[0], dyn_seg[1], -1)]
    for off, sz, link in dyn_ranges:
        strtab = b""
        ls = sec_by_index(link)
        if ls and ls[1] == 3:
            strtab = data[ls[4]:ls[4] + ls[5]]
        esz = 16 if is64 else 8
        for k in range(min(sz // esz, 4096)):
            o = off + k * esz
            if o + esz > len(data):
                break
            tag, val = struct.unpack_from(e + ("qQ" if is64 else "iI"),
                                          data, o)
            if tag == 0:
                break
            if tag == 1 and strtab:
                needed.append(_cstr(strtab, val))
    out["needed"] = needed

    # Symbols.
    imports: list[dict[str, Any]] = []
    exports: list[dict[str, Any]] = []
    local_syms = 0
    func_symbols: list[dict[str, Any]] = []
    dyn_names: list[str] = []
    for (n, t, fl, addr, off, sz, link) in raw_secs:
        if t not in (11, 2):
            continue
        ls = sec_by_index(link)
        if not ls or ls[1] != 3:
            anomaly("warning", "Symbol table without a valid string table.")
            continue
        strtab = data[ls[4]:ls[4] + ls[5]]
        esz = 24 if is64 else 16
        count = min(sz // esz, MAX_SYMBOLS)
        for k in range(count):
            o = off + k * esz
            if o + esz > len(data):
                anomaly("warning", "Symbol table runs past end of file.", o)
                break
            if is64:
                nm, info, _oth, shndx, val, size = struct.unpack_from(
                    e + "IBBHQQ", data, o)
            else:
                nm, val, size, info, _oth, shndx = struct.unpack_from(
                    e + "IIIBBH", data, o)
            name = _cstr(strtab, nm)
            if t == 11:
                dyn_names.append(name)
            if k == 0:
                continue
            if not name:
                continue
            stype = info & 0xF
            row = {"name": name, "value": hex(val), "size": size,
                   "type": {0: "notype", 1: "object", 2: "func",
                            3: "section", 4: "file"}.get(stype, str(stype)),
                   "bind": {0: "local", 1: "global", 2: "weak"}.get(
                       info >> 4, str(info >> 4))}
            if t == 11:
                (imports if shndx == 0 else exports).append(row)
            else:
                local_syms += 1
            # Defined function symbols carry the only exact function
            # boundaries an ELF offers without heuristics. Kept with their
            # sizes so the disassembler can bound a function by its symbol
            # instead of guessing from the next call target.
            if stype == 2 and shndx != 0 and val:
                if len(func_symbols) < MAX_FUNCTION_SYMBOLS:
                    func_symbols.append({
                        "name": name, "addr": hex(val), "size": size,
                        "source": ".dynsym" if t == 11 else ".symtab"})
    # PLT relocations: ordered (GOT slot, symbol name) pairs. Used to name
    # PLT stubs; the order of these entries is the order of the stubs for
    # the standard layouts (see plt_map in disasm).
    plt_relocs: list[dict[str, Any]] = []
    for i, (n, t, fl, addr, off, sz, link) in enumerate(raw_secs):
        if t not in (4, 9):
            continue
        nm = sections[i]["name"] if i < len(sections) else ""
        if nm not in (".rel.plt", ".rela.plt"):
            continue
        rela = t == 4
        esz = (24 if rela else 16) if is64 else (12 if rela else 8)
        for k in range(min(sz // esz, MAX_SYMBOLS)):
            o = off + k * esz
            if o + esz > len(data):
                anomaly("warning", "PLT relocation table runs past end "
                        "of file.", o)
                break
            if is64:
                r_off, r_info = struct.unpack_from(e + "QQ", data, o)
                sym = r_info >> 32
            else:
                r_off, r_info = struct.unpack_from(e + "II", data, o)
                sym = r_info >> 8
            plt_relocs.append({
                "got": r_off, "sym": sym,
                "name": dyn_names[sym] if sym < len(dyn_names) else ""})
    out["plt_relocs"] = plt_relocs
    # Dynamic relocations that name a symbol. These are the only sound way to
    # attribute a call that goes straight through the GOT (PLT-less binaries,
    # -fno-plt, hand-written stubs) without guessing at the target.
    got_relocs: list[dict[str, Any]] = []
    got_types = {
        "x86_64": {6: "GLOB_DAT", 7: "JUMP_SLOT"},
        "x86": {6: "GLOB_DAT", 7: "JUMP_SLOT"},
        "aarch64": {1025: "GLOB_DAT", 1026: "JUMP_SLOT"},
        "arm": {21: "GLOB_DAT", 22: "JUMP_SLOT"},
        "mips": {126: "GLOB_DAT", 127: "JUMP_SLOT"},
    }.get(out.get("machine"), {})
    for i, (n, t, fl, addr, off, sz, link) in enumerate(raw_secs):
        if t not in (4, 9):
            continue
        nm = sections[i]["name"] if i < len(sections) else ""
        if nm not in (".rel.dyn", ".rela.dyn"):
            continue
        rela = t == 4
        esz = (24 if rela else 16) if is64 else (12 if rela else 8)
        for k in range(min(sz // esz, MAX_SYMBOLS)):
            o = off + k * esz
            if o + esz > len(data):
                anomaly("warning", "Dynamic relocation table runs past end "
                        "of file.", o)
                break
            if is64:
                r_off, r_info = struct.unpack_from(e + "QQ", data, o)
                r_type, sym = r_info & 0xFFFFFFFF, r_info >> 32
            else:
                r_off, r_info = struct.unpack_from(e + "II", data, o)
                r_type, sym = r_info & 0xFF, r_info >> 8
            kind = got_types.get(r_type)
            if not kind or sym >= len(dyn_names) or not dyn_names[sym]:
                continue
            got_relocs.append({"offset": hex(r_off), "type": kind,
                               "name": dyn_names[sym]})
    out["got_relocs"] = got_relocs
    # Unwind metadata: the only boundary source a stripped binary still
    # carries. Parsed defensively; see parse_eh_frame.
    eh_sec = next((s for s in sections if s["name"] == ".eh_frame"), None)
    if eh_sec is not None:
        out["eh_frame"] = parse_eh_frame(data, eh_sec, is64)
    else:
        out["eh_frame"] = {"status": "absent", "fdes": [],
                           "dropped": 0,
                           "limitations": ["No .eh_frame section."]}
    out["imports"] = imports
    out["exports"] = exports
    out["symtab_symbols"] = local_syms
    out["function_symbols"] = func_symbols
    if len(func_symbols) >= MAX_FUNCTION_SYMBOLS:
        out["limitations"].append(
            f"Function symbol list capped at {MAX_FUNCTION_SYMBOLS} "
            "entries; later symbols are not listed.")
    out["stripped"] = local_syms == 0
    if out["stripped"]:
        out["limitations"].append(
            "No .symtab: local function names are not recoverable "
            "statically; only dynamic imports/exports are named.")

    # Indicators (structure/signature only; not proof).
    ind: list[str] = []
    if b"UPX!" in data[:4096] or b"$Info: This file is packed with the UPX" in data:
        ind.append("upx_signature")
    if not raw_secs:
        ind.append("no_section_headers")
    hi = [s["name"] or str(s["index"]) for s in sections
          if s["entropy"] is not None and s["entropy"] >= 7.2
          and s["size"] >= 512]
    if hi:
        ind.append("high_entropy_sections")
        out["high_entropy_sections"] = hi
    ent_va = entry
    if segments and not any(
            s["flags"].find("x") >= 0 and
            int(s["vaddr"], 16) <= ent_va < int(s["vaddr"], 16) + s["memsz"]
            for s in segments) and entry:
        anomaly("warning", "Entry point is not inside an executable segment.")
        ind.append("entry_outside_exec_segment")
    out["indicators"] = ind
    out["file_entropy"] = _entropy(data)
    return out

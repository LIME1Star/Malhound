"""Memory-dump analysis (PRD 10.4, P5).

Static analysis of raw memory dumps: carved PE images, ASCII/UTF-16
strings, XOR-recovered strings, and IOC extraction. A dump is DATA here -
nothing in it is ever executed, emulated, or mapped. This is the
analysis half of runtime artifact collection; the collection half runs
inside the analyst's VM (dynamic/agent.py, guest_fetch in vm.py) and is
untested on a real guest until a preflight passes.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .iocs import extract_iocs

_IOC_CATEGORIES = ("urls", "onions", "ipv4", "btc_wallets", "emails",
                   "paths", "filenames", "domains")
from .strdec import xor_recovered_values, xor_single_byte
from .strings import extract_strings

_MIN_PE_SIZE = 264  # DOS header + PE signature + file header minimum


def carve_pe_headers(data: bytes, *, max_hits: int = 500) -> list[dict[str, Any]]:
    """Find plausible PE images by DOS/PE signature. Offsets and machine
    types only - carving never validates imports or executes anything,
    and a signature match is reported as a CANDIDATE, not a proven
    in-memory module."""
    hits: list[dict[str, Any]] = []
    start = 0
    while len(hits) < max_hits:
        i = data.find(b"MZ", start)
        if i < 0 or i + 0x40 > len(data):
            break
        start = i + 1
        e_lfanew = int.from_bytes(data[i + 0x3C:i + 0x40], "little")
        if e_lfanew <= 0 or e_lfanew > 0x1000:
            continue
        pe_off = i + e_lfanew
        if pe_off + 6 > len(data) or data[pe_off:pe_off + 4] != b"PE\0\0":
            continue
        machine = int.from_bytes(data[pe_off + 4:pe_off + 6], "little")
        sections = int.from_bytes(data[pe_off + 6:pe_off + 8], "little")
        if not (1 <= sections <= 96):
            continue
        hits.append({
            "offset": i,
            "machine": {0x14C: "x86", 0x8664: "x64"}.get(machine,
                                                         hex(machine)),
            "sections": sections,
            "note": "candidate PE image by signature; not validated or "
                    "reconstructed",
        })
    return hits


def analyze_memory_dump(data: bytes, *, max_strings: int = 20000) -> dict[str, Any]:
    """Full static pass over one dump: carved PE candidates, strings,
    XOR recoveries, IOCs. Every count is real; empty categories are
    reported as empty, never omitted."""
    strings = extract_strings(data)
    values = [s.value for s in strings[:max_strings]]
    xor_hits = xor_single_byte(data)
    raw_iocs = extract_iocs(values + xor_recovered_values(xor_hits))
    # Every category is reported, empty ones included - an absent IOC
    # class is a result, not something to hide.
    iocs = {cat: raw_iocs.get(cat, []) for cat in _IOC_CATEGORIES}
    return {
        "size": len(data),
        "pe_candidates": carve_pe_headers(data),
        "string_count": len(strings),
        "strings_truncated": len(strings) > max_strings,
        "xor_recovered": len(xor_hits),
        "iocs": iocs,
        "limitations": [
            "strings and XOR recovery are static extraction; a string in "
            "a dump is not evidence it was used",
            "PE candidates match signatures only - not reconstructed or "
            "validated images",
            "no live-process attribution: which process owned which bytes "
            "is unknown from a raw dump alone",
        ],
    }


def analyze_memory_dump_file(path: str | Path) -> dict[str, Any]:
    data = Path(path).read_bytes()
    out = analyze_memory_dump(data)
    out["dump_path"] = str(path)
    return out

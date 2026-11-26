"""Deep PE inspection on top of the C core's structure JSON (PRD 8.x).

Adds the structural facts analysts ask for next:
  - overlay detection (bytes beyond the last section, with entropy)
  - Rich header decoding (compiler/build-tool provenance)
  - imphash (import-hash for sample family clustering)
  - authenticode: certificate table presence and size (a signature's
    presence is reported, never treated as proof of trustworthiness)
  - TLS directory and callback addresses
  - .NET detection (CLR header directory)
  - debug directory PDB path (RSDS) when present
  - resource directory summary (types present, count)
"""
from __future__ import annotations

import hashlib
import struct
from typing import Any

from .core import parse_pe

# Well-known Rich header compid values (product/build). Not exhaustive;
# unknown values are reported numerically, which is itself informative.
_RICH_PRODUCTS = {
    0x0103: "VS2015 UCRT", 0x0105: "VS2017", 0x0106: "VS2019",
    0x0107: "VS2022", 0x00FD: "VS2015", 0x00FC: "VS2013",
    0x0001: "import0", 0x0000: "unmarked",
}


def _hx(s: str | None) -> int:
    return int(s, 16) if s else 0


def analyze_overlay(data: bytes, st: dict[str, Any]) -> dict[str, Any]:
    last_end = _hx(st.get("optional_header", {}).get("size_of_headers"))
    for s in st.get("sections", []):
        end = _hx(s["raw_offset"]) + _hx(s["raw_size"])
        last_end = max(last_end, min(end, len(data)))
    if last_end >= len(data):
        return {"present": False}
    overlay = data[last_end:]
    freq = [0] * 256
    for b in overlay:
        freq[b] += 1
    import math
    ent = -sum((c / len(overlay)) * math.log2(c / len(overlay))
               for c in freq if c)
    return {
        "present": True,
        "offset": f"0x{last_end:x}",
        "size": len(overlay),
        "entropy": round(ent, 4),
        "note": "Bytes appended beyond the section table's data. Packers, "
                "installers and droppers often hide payloads here; overlays "
                "also occur legitimately (installers, certificates).",
    }


def analyze_rich_header(data: bytes, pe_off: int) -> dict[str, Any]:
    """Decode the undocumented-but-documented-by-practice Rich header."""
    if pe_off < 0x80 or pe_off > 0x1000:
        return {"present": False}
    region = data[0x40:pe_off]
    idx = region.find(b"Rich")
    if idx < 0:
        return {"present": False}
    rich_pos = 0x40 + idx
    if rich_pos + 8 > len(data):
        return {"present": False}
    (key,) = struct.unpack_from("<I", data, rich_pos + 4)
    # Walk backwards from "Rich" over XOR-obfuscated (compid, count) pairs.
    entries = []
    pos = rich_pos - 8
    while pos >= 0x40:
        v1, v2 = struct.unpack_from("<II", data, pos)
        v1 ^= key
        v2 ^= key
        if v1 == 0x536E6144:  # "DanS" marks the start
            break
        product = (v1 >> 16) & 0xFFFF
        build = v1 & 0xFFFF
        entries.append({
            "product_id": f"0x{product:x}",
            "product": _RICH_PRODUCTS.get(product, "unknown"),
            "build": build,
            "count": v2,
        })
        pos -= 8
    else:
        return {"present": True,
                "error": "DanS marker not found walking back from Rich; "
                         "checksum mismatch or corrupt header."}
    return {
        "present": True,
        "checksum": f"0x{key:08x}",
        "entries": entries,
        "note": "Rich header is linker provenance metadata; it is trivially "
                "spoofable and absent in non-MSVC toolchains.",
    }


def compute_imphash(st: dict[str, Any]) -> dict[str, Any]:
    parts = []
    for dll in st.get("imports", []):
        name = dll.get("dll", "").lower()
        if name.endswith(".dll"):
            name = name[:-4]
        for fn in dll.get("functions", []):
            if fn.get("name"):
                parts.append(f"{name}.{fn['name'].lower()}")
            elif fn.get("ordinal") is not None:
                parts.append(f"{name}.ord{fn['ordinal']}")
    if not parts:
        return {"present": False}
    return {
        "present": True,
        "md5": hashlib.md5(",".join(parts).encode()).hexdigest(),
        "import_count": len(parts),
        "note": "Import hash (Mandiant convention) for clustering related "
                "samples; identical imphashes suggest a shared builder, not "
                "identical behavior.",
    }


def analyze_certificate(data: bytes, st: dict[str, Any]) -> dict[str, Any]:
    cert_dir = next((d for d in st.get("data_directories", [])
                     if d.get("name") == "certificate"), None)
    if not cert_dir or _hx(cert_dir.get("rva")) == 0:
        return {"signed": False}
    # The certificate table is a FILE OFFSET, not an RVA.
    off = _hx(cert_dir["rva"])
    size = cert_dir.get("size", 0)
    out: dict[str, Any] = {"signed": True, "table_offset": f"0x{off:x}",
                           "table_size": size}
    if off + 8 <= len(data):
        length, rev, ctype = struct.unpack_from("<IHH", data, off)
        out["certificate_length"] = length
        out["certificate_type"] = f"0x{ctype:04x}"
        if off + length > len(data):
            out["anomaly"] = "certificate extends past end of file"
    out["note"] = ("A signature blob is present. Its presence is not verified "
                   "here and never proves the publisher is trustworthy; "
                   "verification belongs to a separate step.")
    return out


def analyze_tls(data: bytes, st: dict[str, Any]) -> dict[str, Any]:
    tls = next((d for d in st.get("data_directories", [])
                if d.get("name") == "tls"), None)
    if not tls or _hx(tls.get("rva")) == 0:
        return {"present": False}
    return {
        "present": True,
        "rva": tls["rva"],
        "note": "TLS callbacks run before the entry point; a classic "
                "anti-analysis location. Callback VAs are enumerated by the "
                "recursive disassembler's TLS roots.",
    }


def analyze_dotnet(st: dict[str, Any]) -> dict[str, Any]:
    clr = next((d for d in st.get("data_directories", [])
                if d.get("name") == "clr_header"), None)
    if clr and _hx(clr.get("rva")):
        return {
            "is_dotnet": True,
            "note": "Managed (.NET) assembly: x86 disassembly covers only "
                    "the CLR stub; MSIL analysis requires a .NET-aware "
                    "engine. Findings for this sample are stub-level.",
        }
    return {"is_dotnet": False}


def analyze_debug_dir(data: bytes, st: dict[str, Any]) -> dict[str, Any]:
    dbg = next((d for d in st.get("data_directories", [])
                if d.get("name") == "debug"), None)
    if not dbg or _hx(dbg.get("rva")) == 0:
        return {"present": False}
    # Walk IMAGE_DEBUG_DIRECTORY entries via section mapping.
    from .rdisasm import _Image
    image = _Image(data, st)
    raw = image.read(image.base + _hx(dbg["rva"]), min(dbg.get("size", 0), 28 * 16))
    out: dict[str, Any] = {"present": True}
    if raw:
        for off in range(0, len(raw) - 28 + 1, 28):
            (chars, ts, maj, minor, dtype, size_data, addr, ptr) = \
                struct.unpack_from("<IIHHIIII", raw, off)
            if dtype == 2 and ptr and size_data >= 24:  # CodeView
                cv = data[ptr:ptr + size_data]
                if cv[:4] == b"RSDS":
                    pdb = cv[24:].split(b"\x00")[0].decode("ascii", "replace")
                    out["pdb_path"] = pdb
                    break
    if "pdb_path" in out:
        out["note"] = ("PDB path is developer-machine provenance; often "
                       "leaks build usernames and project layouts.")
    return out


def analyze_resources(data: bytes, st: dict[str, Any]) -> dict[str, Any]:
    res = next((d for d in st.get("data_directories", [])
                if d.get("name") == "resource"), None)
    if not res or _hx(res.get("rva")) == 0:
        return {"present": False}
    from .rdisasm import _Image
    image = _Image(data, st)
    base_va = image.base + _hx(res["rva"])

    _TYPES = {1: "cursor", 2: "bitmap", 3: "icon", 4: "menu", 5: "dialog",
              6: "string_table", 9: "accelerator", 10: "raw",
              11: "message_table", 12: "group_cursor", 14: "group_icon",
              16: "version", 24: "manifest"}
    types: dict[str, int] = {}

    def walk(dir_off: int, depth: int) -> None:
        if depth > 3:
            return
        hdr = image.read(base_va + dir_off, 16)
        if not hdr or len(hdr) < 16:
            return
        _, _, _, _, n_named, n_id = struct.unpack_from("<IIHHHH", hdr)
        for i in range(min(n_named + n_id, 64)):
            ent = image.read(base_va + dir_off + 16 + i * 8, 8)
            if not ent or len(ent) < 8:
                return
            name, child = struct.unpack_from("<II", ent)
            if depth == 0 and name < 0x80000000:
                tname = _TYPES.get(name, f"type_{name}")
                types[tname] = types.get(tname, 0) + 1
            if child & 0x80000000:
                walk(child & 0x7FFFFFFF, depth + 1)

    walk(0, 0)
    return {"present": True, "types": types,
            "note": "Resource summary only; payloads are not extracted in "
                    "this pass."}


def deep_analyze(data: bytes) -> dict[str, Any]:
    """One-call deep PE profile. Safe on any bytes."""
    result = parse_pe(data)
    out: dict[str, Any] = {"parse_status": result.status}
    if not result.is_pe:
        out["note"] = "not a supported PE; deep analysis not attempted"
        return out
    st = result.structure
    pe_off = _hx(st.get("dos_header", {}).get("e_lfanew"))
    out.update({
        "overlay": analyze_overlay(data, st),
        "rich_header": analyze_rich_header(data, pe_off),
        "imphash": compute_imphash(st),
        "certificate": analyze_certificate(data, st),
        "tls": analyze_tls(data, st),
        "dotnet": analyze_dotnet(st),
        "debug_directory": analyze_debug_dir(data, st),
        "resources": analyze_resources(data, st),
    })
    return out

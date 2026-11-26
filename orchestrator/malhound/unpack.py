"""Recursive inert unpacking: find zip/PE payloads in PE resources and
overlays, extract them, and run the same static pipeline on every level.

Hard rules:
- Extraction is byte copying. Carved files are written to disk only so an
  analyst can inspect them; nothing is ever executed, emulated or loaded.
- Zip passwords are never assumed. A candidate password counts only when the
  zip's own CRC check passes on extraction (zipfile raises otherwise); the
  report says which password was verified, per entry.
- Budgets (depth, file count, sizes) are hard caps; hitting one is reported
  as a limitation, never silently truncated.
"""
from __future__ import annotations

import hashlib
import io
import re
import zipfile
from pathlib import Path
from typing import Any

from .core import parse_pe
from .iocs import extract_iocs, merge_iocs
from .pedeep import deep_analyze
from .strings import extract_strings

MAX_DEPTH = 4
MAX_FILES = 256
MAX_BLOB = 64 * 1024 * 1024
MAX_ZIP_ENTRIES = 512

# Publicly documented passwords for in-the-wild sample containers. Each one
# is verified against the actual file (zip CRC) before use is claimed.
DEFAULT_ZIP_PASSWORDS = ["infected", "WNcry@2ol7"]

_MAGICS = [
    (b"PK\x03\x04", "zip"),
    (b"MZ", "pe"),
    (b"\x7fELF", "elf"),
    (b"\x1f\x8b", "gzip"),
    (b"WANACRY!", "wanacry-container"),
    (b"Rar!", "rar"),
    (b"%PDF", "pdf"),
]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sniff(data: bytes) -> str:
    for magic, kind in _MAGICS:
        if data[:len(magic)] == magic:
            if kind == "pe":
                # require an actual PE signature at e_lfanew, not just MZ
                if len(data) < 0x40:
                    return "data"
                pe_off = int.from_bytes(data[0x3C:0x40], "little")
                if pe_off + 4 > len(data) or data[pe_off:pe_off + 4] != b"PE\0\0":
                    return "data"
            if kind == "zip" and not zipfile.is_zipfile(io.BytesIO(data)):
                return "data"
            return kind
    return "data"


def _hx(v) -> int:
    if isinstance(v, int):
        return v
    return int(str(v), 16) if v else 0


def _rva_to_offset(sections: list[dict], rva: int) -> int | None:
    for s in sections:
        va, vs = _hx(s["virtual_address"]), _hx(s["virtual_size"])
        ro, rs = _hx(s["raw_offset"]), _hx(s["raw_size"])
        if va <= rva < va + max(vs, rs):
            return ro + (rva - va)
    return None


def find_carve_candidates(data: bytes, deep: dict,
                          structure: dict) -> list[dict]:
    """Resource entries and overlay whose first bytes are a zip or PE."""
    cands: list[dict] = []
    res = deep.get("resources", {})
    for e in res.get("entries", []):
        fb = e.get("first_bytes", "")
        if not (fb.startswith("504b03") or fb.startswith("4d5a")):
            continue
        off = _rva_to_offset(structure.get("sections", []), _hx(e["rva"]))
        if off is None or off + e["size"] > len(data):
            continue
        cands.append({
            "origin": f"resource/{e['type']}/{e.get('name', '?')}",
            "data": data[off:off + e["size"]],
        })
    ov = deep.get("overlay", {})
    if ov.get("present") and ov.get("size", 0) >= 4:
        off = _hx(ov["offset"])
        head = data[off:off + 4]
        if head[:3] == b"PK\x03" or head[:2] == b"MZ":
            cands.append({"origin": "overlay",
                          "data": data[off:off + ov["size"]]})
    return cands


_SAFE_NAME = re.compile(r"[^A-Za-z0-9._@()+-]+")


def _safe_name(name: str) -> str:
    name = name.replace("\\", "/").split("/")[-1]
    name = _SAFE_NAME.sub("_", name).strip("._") or "blob"
    return name[:120]


# APIs that matter for behavioral reading of a carved component. Presence
# is import-table evidence only - it says the binary CAN call them, not that
# it does at runtime.
_NOTABLE_APIS = {
    "createmutexa", "createmutexw", "createmutexexa", "openmutexa",
    "createservicea", "createservicew", "startservicea",
    "urldownloadtofilea", "urldownloadtofilew",
    "internetopena", "internetopenw", "internetopenurla",
    "httpopenrequesta", "httpsendrequesta",
    "cryptencrypt", "cryptdecrypt", "cryptacquirecontexta",
    "virtualalloc", "virtualprotect", "writeprocessmemory",
    "createremotethread", "shellexecutea", "shellexecutew", "winexec",
    "regsetvalueexa", "regsetvalueexw", "copyfilea", "movefilea",
    "gettickcount", "sleep", "wsastartup", "socket", "connect",
}


def _pe_summary(data: bytes) -> dict[str, Any]:
    parsed = parse_pe(data)
    if not parsed.is_pe:
        return {"is_pe": False}
    st = parsed.structure
    deep = deep_analyze(data)
    imps = st.get("imports", [])
    dlls, funcs = [], 0
    notable: set[str] = set()
    for d in imps if isinstance(imps, list) else []:
        dlls.append(d.get("dll", "?"))
        for f in d.get("functions", []):
            funcs += 1
            name = (f.get("name") or "").lower()
            if name in _NOTABLE_APIS:
                notable.add(f.get("name"))
    return {
        "is_pe": True,
        "machine": st.get("machine"),
        "format": st.get("format"),
        "imphash": deep.get("imports", {}).get("imphash"),
        "dlls": sorted(dlls),
        "import_count": funcs,
        "notable_apis": sorted(notable),
        "signed": deep.get("certificate", {}).get("signed"),
        "overlay_size": deep.get("overlay", {}).get("size", 0),
    }


def _extract_zip(blob: bytes, passwords: list[str]) -> tuple[list[dict], list[str]]:
    """Return (entries, notes). Each entry: name, size, encrypted, data (or
    None), password (the verified one, or None). Extraction CRC-checks every
    byte; a wrong password raises and is recorded, never silently accepted."""
    entries: list[dict] = []
    notes: list[str] = []
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        infos = zf.infolist()[:MAX_ZIP_ENTRIES]
        if len(zf.infolist()) > MAX_ZIP_ENTRIES:
            notes.append(f"zip entry cap hit ({MAX_ZIP_ENTRIES})")
        for info in infos:
            encrypted = bool(info.flag_bits & 0x1)
            rec = {"name": info.filename, "size": info.file_size,
                   "encrypted": encrypted, "password": None, "data": None}
            if info.file_size > MAX_BLOB:
                notes.append(f"skipped {info.filename}: over size cap")
                entries.append(rec)
                continue
            if not encrypted:
                rec["data"] = zf.read(info.filename)
            else:
                for pw in passwords:
                    try:
                        rec["data"] = zf.read(info.filename, pwd=pw.encode())
                        rec["password"] = pw
                        break
                    except (RuntimeError, zipfile.BadZipFile):
                        continue
                if rec["data"] is None:
                    notes.append(
                        f"no candidate password verified for {info.filename}")
            entries.append(rec)
    return entries, notes


def unpack_bytes(root_name: str, data: bytes, outdir: Path | None,
                 *, passwords: list[str] | None = None,
                 max_depth: int = MAX_DEPTH) -> dict[str, Any]:
    """Recursively unpack and statically analyze. Returns the report tree."""
    passwords = list(passwords or []) + [
        p for p in DEFAULT_ZIP_PASSWORDS if p not in (passwords or [])]
    stats = {"files_written": 0, "archives": 0, "pes": 0,
             "encrypted_entries": 0, "undecrypted_entries": 0}
    limitations: list[str] = []
    counter = [0]

    def walk(name: str, blob: bytes, depth: int) -> dict[str, Any]:
        kind = sniff(blob)
        node: dict[str, Any] = {
            "name": name, "kind": kind, "depth": depth,
            "size": len(blob), "sha256": _sha256(blob),
        }
        if len(blob) > MAX_BLOB:
            node["note"] = "over size cap; hashed only"
            limitations.append(f"{name}: over size cap")
            return node
        if kind != "zip":
            # containers are not string-scanned: their bytes are just their
            # children's bytes, so IOCs would be double-attributed. Each
            # child is scanned at its own level instead.
            strings = [es.value for es in extract_strings(blob)]
            node["string_count"] = len(strings)
            iocs = extract_iocs(strings)
            if iocs:
                node["iocs"] = iocs
        children: list[dict] = []
        if kind == "pe":
            stats["pes"] += 1
            node["pe"] = _pe_summary(blob)
            if depth < max_depth:
                try:
                    deep = deep_analyze(blob)
                    st = parse_pe(blob).structure
                    for c in find_carve_candidates(blob, deep, st):
                        children.append(
                            walk(f"{name}!{c['origin']}", c["data"], depth + 1))
                except Exception as exc:  # parse failure is data, not crash
                    limitations.append(f"{name}: carve scan failed: {exc}")
        elif kind == "zip":
            stats["archives"] += 1
            entries, notes = _extract_zip(blob, passwords)
            limitations.extend(f"{name}: {n}" for n in notes)
            for e in entries:
                if e["encrypted"]:
                    stats["encrypted_entries"] += 1
                if e["data"] is None:
                    stats["undecrypted_entries"] += 1
                    children.append({
                        "name": f"{name}!{e['name']}", "kind": "zip-entry",
                        "depth": depth + 1, "size": e["size"],
                        "encrypted": True, "decrypted": False,
                    })
                    continue
                child = walk(f"{name}!{e['name']}", e["data"], depth + 1)
                if e["password"]:
                    child["password_verified"] = e["password"]
                children.append(child)
        if children:
            node["children"] = children
        # write carved children (not the root sample itself) to disk, inert
        if outdir is not None and depth >= 1:
            if stats["files_written"] >= MAX_FILES:
                limitations.append("carved file cap hit")
            else:
                counter[0] += 1
                outdir.mkdir(parents=True, exist_ok=True)
                fname = f"d{depth:02d}-{counter[0]:04d}-{_safe_name(name)}"
                (outdir / fname).write_bytes(blob)
                stats["files_written"] += 1
                node["carved_path"] = str(outdir / fname)
        return node

    tree = walk(root_name, data, 0)
    per_file: dict[str, dict[str, list[str]]] = {}

    def collect(node: dict[str, Any]) -> None:
        if node.get("iocs"):
            per_file[node["name"]] = node["iocs"]
        for c in node.get("children", []):
            collect(c)

    collect(tree)
    return {
        "tree": tree,
        "stats": stats,
        "limitations": sorted(set(limitations)),
        "iocs_merged": merge_iocs(per_file),
        "iocs_by_file": {k: per_file[k] for k in sorted(per_file)},
        "passwords_verified": sorted({
            n.get("password_verified")
            for n in _flatten(tree) if n.get("password_verified")}),
        "note": "All extraction is byte copying; nothing carved is executed "
                "or emulated. Zip passwords were verified by the archive's "
                "own CRC check, never assumed.",
    }


def _flatten(node: dict[str, Any]):
    yield node
    for c in node.get("children", []):
        yield from _flatten(c)

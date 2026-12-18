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
MAX_ZIP_TOTAL = 256 * 1024 * 1024  # decompressed bytes per archive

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
    (b"!<arch>\n", "ar"),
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
            if kind == "ar" and data[8:21] == b"debian-binary":
                return "deb"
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


MAX_TAR_ENTRIES = 2048
MAX_DEB_UNCOMPRESSED = 128 * 1024 * 1024
INSTALL_SCRIPTS = {"preinst", "postinst", "prerm", "postrm", "config"}
_SCRIPT_PATTERNS = [
    ("download", re.compile(rb"\b(wget|curl|tftp|ftpget)\b")),
    ("chmod_exec", re.compile(rb"chmod\s+(\+x|[0-7]*[1357][0-7]{0,2}\b)")),
    ("tmp_path", re.compile(rb"/(tmp|dev/shm|var/tmp)/")),
    ("persistence", re.compile(
        rb"(crontab|/etc/cron|systemctl\s+enable|rc\.local|\.bashrc"
        rb"|/etc/init\.d|ld\.so\.preload)")),
    ("encoded_exec", re.compile(rb"base64\s+(-d|--decode)|\|\s*(ba)?sh\b")),
    ("netcat", re.compile(rb"\b(nc|ncat|netcat)\b")),
    ("ssh_keys", re.compile(rb"authorized_keys")),
    ("delete_logs", re.compile(rb"(rm\s+-rf?\s+/var/log|history\s+-c)")),
]


def _ar_members(blob: bytes) -> tuple[list[tuple[str, bytes]], list[str]]:
    """Parse a Debian ar archive. Bounds-checked; never extracts to disk."""
    notes: list[str] = []
    out: list[tuple[str, bytes]] = []
    pos = 8
    while pos + 60 <= len(blob) and len(out) < 16:
        hdr = blob[pos:pos + 60]
        if hdr[58:60] != b"`\n":
            notes.append(f"ar: bad member header at {pos}; stopped")
            break
        name = hdr[0:16].decode("latin-1").strip().rstrip("/")
        try:
            size = int(hdr[48:58].decode("latin-1").strip())
        except ValueError:
            notes.append(f"ar: bad size field at {pos}; stopped")
            break
        body_start = pos + 60
        if size < 0 or body_start + size > len(blob):
            notes.append(f"ar: member {name} extends past end of file")
            size = max(0, len(blob) - body_start)
        out.append((name, blob[body_start:body_start + size]))
        pos = body_start + size + (size & 1)
    return out, notes


def _decompress_member(name: str, body: bytes) -> tuple[bytes | None, str | None]:
    import bz2
    import gzip
    import lzma
    try:
        if name.endswith(".gz"):
            f = gzip.GzipFile(fileobj=io.BytesIO(body))
        elif name.endswith(".xz"):
            f = lzma.LZMAFile(io.BytesIO(body))
        elif name.endswith(".bz2"):
            f = bz2.BZ2File(io.BytesIO(body))
        elif name.endswith(".tar"):
            return body, None
        elif name.endswith((".zst", ".zstd")):
            from .zstd import (ZstdError, ZstdTooLarge, ZstdUnavailable,
                               decompress)
            try:
                return decompress(body, MAX_DEB_UNCOMPRESSED), None
            except ZstdUnavailable:
                return None, (f"{name}: zstd decompression unavailable "
                              "(libzstd not found on this system); "
                              "contents were NOT analysed")
            except ZstdTooLarge:
                return None, (f"{name}: decompressed size over "
                              f"{MAX_DEB_UNCOMPRESSED} bytes; not analysed "
                              "(possible decompression bomb)")
            except ZstdError as exc:
                return None, f"{name}: zstd decompression failed ({exc})"
        else:
            return None, f"{name}: unknown compression; not analysed"
        data = f.read(MAX_DEB_UNCOMPRESSED + 1)
    except Exception as exc:  # corrupt stream: report, never crash
        return None, f"{name}: decompression failed ({exc})"
    if len(data) > MAX_DEB_UNCOMPRESSED:
        return None, (f"{name}: decompressed size over "
                      f"{MAX_DEB_UNCOMPRESSED} bytes; not analysed "
                      "(possible decompression bomb)")
    return data, None


def _tar_entries(tar_bytes: bytes, label: str):
    """Yield (record, data|None). Regular files only are read; links,
    devices and directories are recorded as metadata and never created.
    Paths are recorded as stored but nothing is ever written to them."""
    import tarfile
    notes: list[str] = []
    recs: list[dict] = []
    try:
        tf = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:")
    except tarfile.TarError as exc:
        return [], [f"{label}: tar unreadable ({exc})"]
    try:
        _walk_tar(tf, recs, notes, label)
    except Exception as exc:  # corrupt tar mid-stream: keep what we got
        notes.append(f"{label}: tar corrupt after {len(recs)} entries "
                     f"({exc})")
    return recs, notes


def _walk_tar(tf, recs, notes, label):
    total = 0
    with tf:
        for n, m in enumerate(tf):
            if n >= MAX_TAR_ENTRIES:
                notes.append(f"{label}: entry cap hit ({MAX_TAR_ENTRIES})")
                break
            path = m.name
            unsafe = (path.startswith("/") or ".." in path.split("/")
                      or "\x00" in path)
            rec = {"path": path, "size": m.size, "mode": oct(m.mode),
                   "unsafe_path": unsafe,
                   "type": ("file" if m.isreg() else "dir" if m.isdir()
                            else "symlink" if m.issym()
                            else "hardlink" if m.islnk() else "special"),
                   "data": None}
            if m.issym() or m.islnk():
                rec["link_target"] = m.linkname
                if m.linkname.startswith("/") or ".." in \
                        m.linkname.split("/"):
                    rec["unsafe_link"] = True
            if m.isreg():
                if m.size > MAX_BLOB:
                    notes.append(f"{label}: {path} over size cap; skipped")
                elif total + m.size > MAX_DEB_UNCOMPRESSED:
                    notes.append(f"{label}: total size cap hit; "
                                 "remaining files skipped")
                    recs.append(rec)
                    break
                else:
                    f = tf.extractfile(m)
                    if f is not None:
                        rec["data"] = f.read(m.size)
                        total += m.size
            recs.append(rec)


def _script_indicators(data: bytes) -> list[str]:
    return [name for name, rx in _SCRIPT_PATTERNS if rx.search(data)]


def _parse_control(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    key = None
    for line in text.splitlines():
        if line[:1] in (" ", "\t") and key:
            continue
        if ":" in line:
            key, _, val = line.partition(":")
            if key in ("Package", "Version", "Architecture", "Maintainer",
                       "Depends", "Section", "Priority", "Description",
                       "Homepage"):
                out[key] = val.strip()
    return out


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
        total = 0
        for info in infos:
            encrypted = bool(info.flag_bits & 0x1)
            rec = {"name": info.filename, "size": info.file_size,
                   "encrypted": encrypted, "password": None, "data": None}
            if info.file_size > MAX_BLOB:
                notes.append(f"skipped {info.filename}: over size cap")
                entries.append(rec)
                continue
            if total + info.file_size > MAX_ZIP_TOTAL:
                # Declared sizes are attacker-controlled, so the ceiling is
                # also enforced on what is actually read (MH-015).
                notes.append(f"skipped {info.filename}: archive total "
                             f"would exceed {MAX_ZIP_TOTAL} bytes")
                entries.append(rec)
                continue

            def _bounded(pwd=None, info=info):
                with zf.open(info, pwd=pwd) as fh:
                    data = fh.read(info.file_size + 1)
                if len(data) > info.file_size:
                    raise zipfile.BadZipFile("member larger than declared")
                return data

            if not encrypted:
                try:
                    rec["data"] = _bounded()
                except zipfile.BadZipFile:
                    notes.append(f"skipped {info.filename}: size does not "
                                 f"match the declared size")
            else:
                for pw in passwords:
                    try:
                        rec["data"] = _bounded(pw.encode())
                        rec["password"] = pw
                        break
                    except (RuntimeError, zipfile.BadZipFile):
                        continue
                if rec["data"] is None:
                    notes.append(
                        f"no candidate password verified for {info.filename}")
            if rec["data"] is not None:
                total += len(rec["data"])
            entries.append(rec)
    return entries, notes


def _elf_ok(flag: bool | None) -> bool:
    """Explicit argument wins; otherwise the env flag (experimental.py)."""
    if flag is not None:
        return flag
    from .experimental import elf_enabled
    return elf_enabled()


def unpack_bytes(root_name: str, data: bytes, outdir: Path | None,
                 *, passwords: list[str] | None = None,
                 max_depth: int = MAX_DEPTH,
                 experimental_elf: bool | None = None) -> dict[str, Any]:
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
        if kind not in ("zip", "deb"):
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
        elif kind == "elf":
            if not _elf_ok(experimental_elf):
                node["note"] = "ELF analysis is turned off for this run"
                limitations.append(
                    f"{name}: ELF analysis turned off for this run")
                return node
            stats["elfs"] = stats.get("elfs", 0) + 1
            node["elf"] = {**_elf_summary(blob), "experimental": True}
        elif kind == "deb":
            if not _elf_ok(experimental_elf):
                node["note"] = ".deb analysis is turned off for this run"
                limitations.append(
                    f"{name}: .deb analysis turned off for this run")
                return node
            stats["archives"] += 1
            members, notes = _ar_members(blob)
            limitations.extend(f"{name}: {n}" for n in notes)
            node["deb"] = {"members": [{"name": n, "size": len(b)}
                                       for n, b in members]}
            for mname, mbody in members:
                if not mname.startswith(("control.tar", "data.tar")):
                    continue
                part = "control" if mname.startswith("control") else "data"
                tar_bytes, why = _decompress_member(mname, mbody)
                if tar_bytes is None:
                    limitations.append(f"{name}: {why}")
                    node["deb"].setdefault("not_analysed", []).append(
                        {"member": mname, "reason": why})
                    continue
                recs, tnotes = _tar_entries(tar_bytes, f"{name}:{mname}")
                limitations.extend(tnotes)
                for r in recs:
                    base = r["path"].removeprefix("./") or r["path"]
                    if r["unsafe_path"]:
                        limitations.append(
                            f"{name}: {part} entry with unsafe path "
                            f"{r['path']!r} (recorded, never written to it)")
                    if r["data"] is None:
                        if r["type"] in ("symlink", "hardlink", "special"):
                            children.append({
                                "name": f"{name}!{part}/{base}",
                                "kind": r["type"], "depth": depth + 1,
                                "size": 0, "archive_path": r["path"],
                                "link_target": r.get("link_target"),
                                "unsafe_link": r.get("unsafe_link", False)})
                        continue
                    if depth >= max_depth:
                        limitations.append(
                            f"{name}: depth limit; {base} not walked")
                        continue
                    child = walk(f"{name}!{part}/{base}", r["data"],
                                 depth + 1)
                    child["archive_path"] = r["path"]
                    child["unsafe_path"] = r["unsafe_path"]
                    child["mode"] = r["mode"]
                    if part == "control":
                        if base == "control":
                            node["deb"]["control"] = _parse_control(
                                r["data"].decode("utf-8", "replace"))
                        if base in INSTALL_SCRIPTS:
                            child["install_script"] = True
                            child["script_indicators"] = \
                                _script_indicators(r["data"])
                    children.append(child)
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
        "note": "All extraction is byte copying in memory or into flat, "
                "sanitized file names; archive paths are never used as "
                "write paths; links and devices are never created; "
                "nothing is executed or emulated. Zip passwords were verified by the archive's "
                "own CRC check, never assumed.",
    }


def _elf_summary(blob: bytes) -> dict[str, Any]:
    from .elf import parse_elf
    e = parse_elf(blob)
    if "class" not in e:
        return {"status": e["status"]}
    return {"status": e["status"], "machine": e["machine"],
            "class": e["class"], "type": e["type"],
            "stripped": e["stripped"], "needed": e["needed"],
            "imports": len(e["imports"]),
            "indicators": e["indicators"]}


def _flatten(node: dict[str, Any]):
    yield node
    for c in node.get("children", []):
        yield from _flatten(c)

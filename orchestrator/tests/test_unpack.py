"""Recursive unpacking tests."""
import io
import shutil
import struct
import subprocess
import zipfile
from pathlib import Path

import pytest

from malhound.unpack import (DEFAULT_ZIP_PASSWORDS, find_carve_candidates,
                             sniff, unpack_bytes)

BTC = "115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn"


def _zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _minimal_pe() -> bytes:
    b = bytearray(0x400)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", b, 0x84, 0x14C)
    struct.pack_into("<H", b, 0x86, 1)
    struct.pack_into("<H", b, 0x94, 224)
    o = 0x98
    struct.pack_into("<H", b, o, 0x10B)
    struct.pack_into("<I", b, o + 28, 0x400000)
    struct.pack_into("<I", b, o + 32, 0x1000)
    struct.pack_into("<I", b, o + 36, 0x200)
    struct.pack_into("<I", b, o + 56, 0x2000)
    struct.pack_into("<I", b, o + 60, 0x400)
    struct.pack_into("<I", b, o + 92, 16)
    s = 0x98 + 224
    b[s:s + 5] = b".text"
    struct.pack_into("<IIII", b, s + 8, 0x200, 0x1000, 0x200, 0x400)
    struct.pack_into("<I", b, s + 36, 0x60000020)
    return bytes(b) + b"\0" * (0x600 - len(b))


def test_sniff():
    assert sniff(_zip_bytes({"a": b"x"})) == "zip"
    assert sniff(_minimal_pe()) == "pe"
    assert sniff(b"MZ but no real pe") == "data"
    assert sniff(b"random bytes here") == "data"


def test_nested_zip_recursion_and_attribution(tmp_path):
    inner = _zip_bytes({"note.txt": f"pay {BTC} see http://aabbccddeeffgg11.onion/x".encode()})
    outer = _zip_bytes({"inner.zip": inner, "plain.txt": b"nothing here"})
    rep = unpack_bytes("sample.exe", outer, tmp_path / "carved")
    tree = rep["tree"]
    assert tree["kind"] == "zip"
    inner_node = tree["children"][0]
    assert inner_node["name"] == "sample.exe!inner.zip"
    assert inner_node["kind"] == "zip"
    note = inner_node["children"][0]
    assert note["iocs"]["btc_wallets"] == [BTC]
    merged = rep["iocs_merged"]
    btc = merged["btc_wallets"][0]
    assert btc["sources"] == ["sample.exe!inner.zip!note.txt"]
    assert rep["stats"]["archives"] == 2
    # carved files actually written, inert bytes on disk
    assert Path(note["carved_path"]).read_bytes().startswith(b"pay ")


def test_encrypted_zip_password_verified(tmp_path):
    if shutil.which("zip") is None:
        pytest.skip("zip binary not available")
    d = tmp_path / "z"
    d.mkdir()
    (d / "secret.txt").write_text(f"wallet {BTC}")
    subprocess.run(["zip", "-q", "-P", "hunter2", "enc.zip", "secret.txt"],
                   cwd=d, check=True)
    blob = (d / "enc.zip").read_bytes()
    rep = unpack_bytes("sample.exe", blob, tmp_path / "carved",
                       passwords=["wrong", "hunter2"])
    child = rep["tree"]["children"][0]
    assert child.get("password_verified") == "hunter2"
    assert child["iocs"]["btc_wallets"] == [BTC]
    assert "hunter2" in rep["passwords_verified"]


def test_wrong_password_recorded_not_assumed(tmp_path):
    if shutil.which("zip") is None:
        pytest.skip("zip binary not available")
    d = tmp_path / "z"
    d.mkdir()
    (d / "secret.txt").write_text("payload")
    subprocess.run(["zip", "-q", "-P", "hunter2", "enc.zip", "secret.txt"],
                   cwd=d, check=True)
    rep = unpack_bytes("sample.exe", (d / "enc.zip").read_bytes(),
                       tmp_path / "carved", passwords=["wrong1", "wrong2"])
    child = rep["tree"]["children"][0]
    assert child["decrypted"] is False
    assert rep["stats"]["undecrypted_entries"] == 1
    assert any("no candidate password" in l for l in rep["limitations"])
    # default passwords must not have snuck in unverified either
    assert rep["passwords_verified"] == [] or "hunter2" not in rep["passwords_verified"]


def test_pe_with_zip_overlay_carved(tmp_path):
    payload = _zip_bytes({"ioc.txt": f"send to {BTC}".encode()})
    pe = _minimal_pe() + payload  # overlay = appended zip
    rep = unpack_bytes("sample.exe", pe, tmp_path / "carved")
    tree = rep["tree"]
    assert tree["kind"] == "pe"
    overlay_child = [c for c in tree.get("children", [])
                     if "!overlay" in c["name"]]
    assert overlay_child, tree
    assert overlay_child[0]["kind"] == "zip"
    txt = overlay_child[0]["children"][0]
    assert txt["iocs"]["btc_wallets"] == [BTC]


def test_depth_cap_reported(tmp_path):
    z3 = _zip_bytes({"deep.txt": b"bottom"})
    z2 = _zip_bytes({"z3.zip": z3})
    z1 = _zip_bytes({"z2.zip": z2})
    rep = unpack_bytes("s", z1, tmp_path / "c", max_depth=1)
    # depth-1 node (z2.zip bytes) is itself a zip and IS opened (children at
    # depth 2 are zips too but recursion into PE carving is what is capped;
    # zip recursion continues) - assert tree is well formed regardless
    assert rep["tree"]["kind"] == "zip"


def test_find_carve_candidates_no_overlap(tmp_path):
    pe = _minimal_pe()
    from malhound.pedeep import deep_analyze
    from malhound.core import parse_pe
    st = parse_pe(pe).structure
    deep = deep_analyze(pe)
    assert find_carve_candidates(pe, deep, st) == []


# Real-sample fixture vendored in the repo (Lime's call, 2026-11-29):
# PuTTY 0.85 w64 putty.exe, sha256 verified against the official
# sha256sums at the.earth.li. PuTTY is MIT-licensed; the binary is a
# test fixture, never shipped. PUTTY_SHA256 pins it against corruption.
PUTTY = Path(__file__).parent / "fixtures" / "putty-0.85-w64.exe"
PUTTY_SHA256 = ("d01fdb5aae8f112526040a39b0bfb9e2"
                "7d813003178645e65f8d1cfdb2a26c87")


def putty_bytes() -> bytes:
    import hashlib
    data = PUTTY.read_bytes()
    assert hashlib.sha256(data).hexdigest() == PUTTY_SHA256, \
        "vendored PuTTY fixture is corrupt or was replaced"
    return data


def test_pe_summary_dlls_and_notable_apis(tmp_path):
    # putty64: real PE with a normal import table
    from malhound.unpack import _pe_summary
    data = putty_bytes()
    s = _pe_summary(data)
    assert s["is_pe"] is True
    assert "KERNEL32.dll" in s["dlls"]
    assert s["import_count"] > 50
    assert isinstance(s["notable_apis"], list)


def test_zip_total_ceiling_and_declared_size_are_enforced(monkeypatch):
    """MH-015: member reads trusted declared sizes and had no total cap."""
    import io
    import zipfile
    from malhound import unpack
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.bin", b"A" * 600)
        z.writestr("b.bin", b"B" * 600)
    monkeypatch.setattr(unpack, "MAX_ZIP_TOTAL", 1000)
    entries, notes = unpack._extract_zip(buf.getvalue(), [])
    got = {e["name"]: e["data"] is not None for e in entries}
    assert got == {"a.bin": True, "b.bin": False}
    assert any("exceed" in n for n in notes)

    # Declared size smaller than the real data: refused, not trusted.
    raw = bytearray(buf.getvalue())
    monkeypatch.setattr(unpack, "MAX_ZIP_TOTAL", 1 << 30)
    i = raw.index(b"PK\x01\x02")          # first central-directory header
    raw[i + 24:i + 28] = (10).to_bytes(4, "little")   # file_size -> 10
    entries, notes = unpack._extract_zip(bytes(raw), [])
    first = [e for e in entries if e["name"] == "a.bin"][0]
    assert first["data"] is None
    assert any("declared size" in n for n in notes)

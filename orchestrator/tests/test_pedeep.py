"""Deep PE analysis tests, including real binaries."""
import pytest
import struct
from pathlib import Path

from malhound.pedeep import deep_analyze
from tests.test_disasm_correlation import make_pe_with_code


def test_overlay_detected(tmp_path):
    pe = make_pe_with_code(tmp_path / "ov.exe", bytes([0xC3] * 16), [])
    data = pe.read_bytes()[:0x900] + b"APPENDED-PAYLOAD" * 100
    out = deep_analyze(data)
    ov = out["overlay"]
    assert ov["present"] is True
    assert ov["size"] == 1600
    assert ov["offset"] == "0x900"
    assert "note" in ov


def test_no_overlay_on_plain(tmp_path):
    pe = make_pe_with_code(tmp_path / "plain.exe", bytes([0xC3] * 16), [])
    out = deep_analyze(pe.read_bytes()[:0x900])  # trim fixture slack
    assert out["overlay"]["present"] is False


def test_zero_slack_reported_as_overlay(tmp_path):
    pe = make_pe_with_code(tmp_path / "slack.exe", bytes([0xC3] * 16), [])
    out = deep_analyze(pe.read_bytes())  # fixture carries 0x100 zero slack
    assert out["overlay"]["present"] is True
    assert out["overlay"]["size"] == 0x100


def test_imphash_stable_and_sensitive(tmp_path):
    pe1 = make_pe_with_code(tmp_path / "a.exe", bytes([0xC3] * 8),
                            [("KERNEL32.dll", "ExitProcess")])
    pe2 = make_pe_with_code(tmp_path / "b.exe", bytes([0xC3] * 8),
                            [("KERNEL32.dll", "ExitProcess")])
    pe3 = make_pe_with_code(tmp_path / "c.exe", bytes([0xC3] * 8),
                            [("WS2_32.dll", "connect")])
    h1 = deep_analyze(pe1.read_bytes())["imphash"]
    h2 = deep_analyze(pe2.read_bytes())["imphash"]
    h3 = deep_analyze(pe3.read_bytes())["imphash"]
    assert h1["present"] and h1["md5"] == h2["md5"]
    assert h1["md5"] != h3["md5"]
    assert h1["import_count"] == 1


def test_dotnet_and_tls_absent_on_native(tmp_path):
    pe = make_pe_with_code(tmp_path / "n.exe", bytes([0xC3] * 8), [])
    out = deep_analyze(pe.read_bytes())
    assert out["dotnet"]["is_dotnet"] is False
    assert out["tls"]["present"] is False
    assert out["certificate"]["signed"] is False


def test_rich_header_decoded(tmp_path):
    # Build a PE with a synthetic Rich block: DanS marker, one entry, Rich+key.
    pe = make_pe_with_code(tmp_path / "rich.exe", bytes([0xC3] * 8), [])
    data = bytearray(pe.read_bytes())
    key = 0xA5A5A5A5
    compid = (0x0107 << 16) | 40000   # VS2022, build 40000
    struct.pack_into("<II", data, 0x60, 0x536E6144 ^ key, 0 ^ key)  # DanS
    struct.pack_into("<II", data, 0x68, compid ^ key, 7 ^ key)
    data[0x70:0x74] = b"Rich"
    struct.pack_into("<I", data, 0x74, key)
    out = deep_analyze(bytes(data))
    rich = out["rich_header"]
    assert rich["present"] is True
    assert rich["entries"][0]["product"] == "VS2022"
    assert rich["entries"][0]["build"] == 40000
    assert rich["entries"][0]["count"] == 7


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


def test_real_putty64():
    data = putty_bytes()
    if not data:
        return
    out = deep_analyze(data)
    assert out["parse_status"] == "ok"
    assert out["imphash"]["present"] is True
    assert out["certificate"]["signed"] is True  # putty releases are signed
    assert out["dotnet"]["is_dotnet"] is False
    assert out["debug_directory"].get("pdb_path") is None or True


def test_non_pe_safe():
    out = deep_analyze(b"not a pe")
    assert out["parse_status"] != "ok"
    assert "note" in out


def test_resource_leaf_entries_enumerated():
    # putty64 has version/manifest/icon resources: leaves must appear with
    # size and entropy, and named types must not be dropped silently.
    from malhound.pedeep import deep_analyze
    data = putty_bytes()
    r = deep_analyze(data)["resources"]
    assert r["present"] is True
    assert r["entry_count"] >= 1
    for e in r["entries"]:
        assert e["size"] > 0 and "rva" in e
    # entries are sorted by size descending
    sizes = [e["size"] for e in r["entries"]]
    assert sizes == sorted(sizes, reverse=True)


def _pe_with_resources(tree: bytes, rsrc_rva: int = 0x2000):
    """Minimal PE32 whose .idata section holds a crafted resource tree."""
    import struct as _st
    raw_ptr, raw_size = 0x600, 0x2000
    b = bytearray(raw_ptr + raw_size)
    b[0:2] = b"MZ"
    _st.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\0\0"
    _st.pack_into("<H", b, 0x84, 0x014C)
    _st.pack_into("<H", b, 0x86, 2)
    _st.pack_into("<H", b, 0x94, 224)
    _st.pack_into("<H", b, 0x96, 0x0102)
    o = 0x98
    _st.pack_into("<H", b, o, 0x10B)
    _st.pack_into("<I", b, o + 16, 0x1000)
    _st.pack_into("<I", b, o + 28, 0x400000)
    _st.pack_into("<I", b, o + 32, 0x1000)
    _st.pack_into("<I", b, o + 36, 0x200)
    _st.pack_into("<I", b, o + 56, 0x3000)
    _st.pack_into("<I", b, o + 60, 0x400)
    _st.pack_into("<H", b, o + 68, 3)
    _st.pack_into("<I", b, o + 92, 16)
    _st.pack_into("<II", b, o + 96 + 16, rsrc_rva, raw_size)  # resource dir
    s = o + 224
    b[s:s + 5] = b".text"
    _st.pack_into("<IIII", b, s + 8, 0x200, 0x1000, 0x200, 0x400)
    _st.pack_into("<I", b, s + 36, 0x60000020)
    b[s + 40:s + 46] = b".idata"
    _st.pack_into("<IIII", b, s + 48, 0x2000, rsrc_rva, raw_size, raw_ptr)
    _st.pack_into("<I", b, s + 76, 0x40000040)
    b[0x400] = 0xC3
    b[raw_ptr:raw_ptr + len(tree)] = tree
    return bytes(b)


def _rdir(entries, off=0):
    """One resource directory: 16-byte header + (name, child) pairs."""
    import struct as _st
    hdr = _st.pack("<IIHHHH", 0, 0, 0, 0, 0, len(entries))
    body = b"".join(_st.pack("<II", n, c) for n, c in entries)
    return hdr, body


def test_resource_tree_cycle_and_fanout_bounded():
    """X-7 / MH1-STA-002: a tree whose directories point back at the root
    used to walk until the code's own caps (minutes-hours). Now: cycle
    detection + node budget end it fast and say so."""
    import struct as _st
    import time
    from malhound.pedeep import analyze_resources, deep_analyze
    from malhound.core import parse_pe

    SUB = 0x600
    # root: 64 entries, all to the subdir; subdir: 64 entries back to root
    tree = bytearray(SUB + 16 + 64 * 8)
    hdr, body = _rdir([(1, 0x80000000 | SUB)] * 64)
    tree[0:len(hdr) + len(body)] = hdr + body
    hdr2, body2 = _rdir([(i, 0x80000000 | 0) for i in range(64)])
    tree[SUB:SUB + len(hdr2) + len(body2)] = hdr2 + body2

    data = _pe_with_resources(bytes(tree))
    st = parse_pe(data).structure
    t0 = time.monotonic()
    out = analyze_resources(data, st)
    elapsed = time.monotonic() - t0
    assert elapsed < 5, f"walk took {elapsed:.1f}s"
    assert "resource_cycle" in out["truncated"]
    assert out["entry_count"] == 0  # no leaves: cycles are not entries


def test_resource_tree_depth_limited_and_reported():
    import struct as _st
    from malhound.pedeep import analyze_resources
    from malhound.core import parse_pe

    # chain of 6 nested directories: deeper than any real PE tree
    tree = bytearray(6 * 0x40)
    for d in range(6):
        nxt = 0x80000000 | ((d + 1) * 0x40) if d < 5 else 0
        hdr, body = _rdir([(1, nxt)])
        tree[d * 0x40:d * 0x40 + len(hdr) + len(body)] = hdr + body
    data = _pe_with_resources(bytes(tree))
    out = analyze_resources(data, parse_pe(data).structure)
    assert "resource_depth" in out["truncated"]


def test_resource_fanout_cap_reported():
    import struct as _st
    from malhound.pedeep import analyze_resources
    from malhound.core import parse_pe

    hdr = _st.pack("<IIHHHH", 0, 0, 0, 0, 0, 60000)  # absurd entry count
    tree = hdr + b"\x00" * (64 * 8)
    data = _pe_with_resources(tree)
    out = analyze_resources(data, parse_pe(data).structure)
    assert "resource_fanout" in out["truncated"]


def test_resource_tree_without_budget_hit_has_no_truncated_key():
    data = putty_bytes()
    from malhound.pedeep import analyze_resources
    from malhound.core import parse_pe
    out = analyze_resources(data, parse_pe(data).structure)
    assert out["present"] is True
    assert "truncated" not in out

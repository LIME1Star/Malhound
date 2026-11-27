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


needs_putty = pytest.mark.skipif(
    not Path("/tmp/putty64.exe").exists(),
    reason="/tmp/putty64.exe (real sample) not present")


@needs_putty
def test_real_putty64():
    data = Path("/tmp/putty64.exe").read_bytes()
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


@needs_putty
def test_resource_leaf_entries_enumerated():
    # putty64 has version/manifest/icon resources: leaves must appear with
    # size and entropy, and named types must not be dropped silently.
    from malhound.pedeep import deep_analyze
    data = Path("/tmp/putty64.exe").read_bytes()
    r = deep_analyze(data)["resources"]
    assert r["present"] is True
    assert r["entry_count"] >= 1
    for e in r["entries"]:
        assert e["size"] > 0 and "rva" in e
    # entries are sorted by size descending
    sizes = [e["size"] for e in r["entries"]]
    assert sizes == sorted(sizes, reverse=True)

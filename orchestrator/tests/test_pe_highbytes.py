"""MH-002: non-ASCII bytes in PE names must not crash parse_pe."""
from malhound.core import parse_pe
from tests.test_orchestrator import make_min_pe


def test_high_bytes_in_section_name_parse_and_round_trip(tmp_path):
    p = make_min_pe(tmp_path / "x.exe")
    b = bytearray(p.read_bytes())
    i = b.index(b".text")
    b[i:i + 5] = b"\xc3\xff.\x80A"
    r = parse_pe(bytes(b))
    assert r.is_pe
    names = [s["name"] for s in r.structure["sections"]]
    assert any(n.startswith("\u00c3\u00ff.\u0080") for n in names), names



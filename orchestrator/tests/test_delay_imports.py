"""MH-001: delay imports use the 32-byte IMAGE_DELAYLOAD_DESCRIPTOR."""
import struct
from pathlib import Path

from malhound.core import parse_pe
from tests.test_orchestrator import make_min_pe


def _rva(raw):  # .idata: raw 0x600 <-> RVA 0x2000
    return raw - 0x600 + 0x2000


def make_delay_pe(path: Path, attrs: int = 1) -> bytes:
    b = bytearray(make_min_pe(path).read_bytes())
    b += bytes(0x600)
    s = 0x98 + 224 + 40
    struct.pack_into("<II", b, s + 8, 0x600, 0x2000)   # vsize
    struct.pack_into("<I", b, s + 16, 0x600)            # raw size
    o = 0x98
    struct.pack_into("<II", b, o + 96 + 13 * 8, _rva(0x900), 96)

    def desc(at, name_raw, iat_raw, int_raw):
        struct.pack_into("<IIIIIIII", b, at, attrs, _rva(name_raw), 0,
                         _rva(iat_raw), _rva(int_raw), 0, 0, 0)

    desc(0x900, 0xA00, 0xA40, 0xA60)
    desc(0x920, 0xAC0, 0xAE0, 0xB00)
    b[0xA00:0xA0C] = b"REALDLL.dll\0"
    struct.pack_into("<I", b, 0xA60, _rva(0xA80))
    struct.pack_into("<H", b, 0xA80, 3)
    b[0xA82:0xA8D] = b"DelayFuncA\0"
    b[0xAC0:0xACA] = b"OTHER.dll\0"
    struct.pack_into("<II", b, 0xB00, 0x80000005, _rva(0xB20))
    struct.pack_into("<H", b, 0xB20, 7)
    b[0xB22:0xB2D] = b"DelayFuncB\0"
    path.write_bytes(bytes(b))
    return bytes(b)


def test_delay_imports_names_and_functions(tmp_path):
    r = parse_pe(make_delay_pe(tmp_path / "d.exe"))
    assert r.is_pe
    di = r.structure["delay_imports"]
    assert [d["dll"] for d in di] == ["REALDLL.dll", "OTHER.dll"]
    assert di[0]["functions"] == [{"name": "DelayFuncA", "hint": 3}]
    assert di[1]["functions"] == [{"ordinal": 5},
                                  {"name": "DelayFuncB", "hint": 7}]


def test_regular_imports_unchanged(tmp_path):
    r = parse_pe(make_min_pe(tmp_path / "x.exe").read_bytes())
    assert r.structure["imports"][0]["dll"] == "KERNEL32.dll"


def test_old_format_va_descriptors_are_reported_not_guessed(tmp_path):
    r = parse_pe(make_delay_pe(tmp_path / "d.exe", attrs=0))
    assert r.structure["delay_imports"] == []
    msgs = " ".join(a["message"] for a in r.structure["anomalies"])
    assert "absolute VAs" in msgs

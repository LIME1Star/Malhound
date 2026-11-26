"""Memory-dump static analysis tests."""
from malhound.db import Store
from malhound.memanalysis import (analyze_memory_dump, carve_pe_headers)
import pytest


def _fake_pe(machine: int = 0x8664, sections: int = 5) -> bytes:
    b = bytearray(0x200)
    b[0:2] = b"MZ"
    b[0x3C:0x40] = (0x80).to_bytes(4, "little")
    b[0x80:0x84] = b"PE\0\0"
    b[0x84:0x86] = machine.to_bytes(2, "little")
    b[0x86:0x88] = sections.to_bytes(2, "little")
    return bytes(b)


def test_carve_finds_pe_candidates():
    dump = b"\x00" * 64 + _fake_pe() + b"junk" + _fake_pe(0x14C, 3)
    hits = carve_pe_headers(dump)
    assert len(hits) == 2
    assert hits[0]["offset"] == 64
    assert hits[0]["machine"] == "x64"
    assert hits[1]["machine"] == "x86"
    assert "not validated" in hits[0]["note"]


def test_carve_rejects_false_signatures():
    assert carve_pe_headers(b"MZ" + b"\x00" * 100) == []
    assert carve_pe_headers(b"no pe here at all") == []


def test_analyze_dump_extracts_iocs_and_strings():
    body = b"connect to 203.0.113.9 now\x00visit http://evil.example/x\x00"
    out = analyze_memory_dump(body + _fake_pe())
    assert out["size"] == len(body) + 0x200
    assert out["string_count"] >= 2
    assert "203.0.113.9" in out["iocs"]["ipv4"]
    assert any("evil.example" in u for u in out["iocs"]["urls"])
    assert len(out["pe_candidates"]) == 1
    assert out["limitations"]  # honest limits always present


def test_analyze_dump_empty_categories_not_omitted():
    out = analyze_memory_dump(b"\x00" * 128)
    assert out["pe_candidates"] == []
    assert out["xor_recovered"] == 0
    assert out["iocs"]["ipv4"] == []


def test_action_records_finding(tmp_path):
    import json, os
    from malhound.cli import dispatch
    from malhound.samples import import_sample
    from tests.test_orchestrator import make_min_pe
    store = Store(tmp_path / "data")
    inv = store.create_investigation("c")
    pe = make_min_pe(tmp_path / "s.exe")
    sid = import_sample(store, inv, pe)
    dump = tmp_path / "dump.bin"
    dump.write_bytes(b"phone 198.51.100.7 home\x00" + _fake_pe())
    os.environ["MALHOUND_DATA"] = str(store.root)
    try:
        out = dispatch("analyze_memory_dump",
                       {"path": str(dump), "sample_id": sid})
    finally:
        del os.environ["MALHOUND_DATA"]
    assert "198.51.100.7" in out["iocs"]["ipv4"]
    fnd = [f for f in store.findings_for(sid, "memory")
           if f["kind"] == "memory_dump_analysis"]
    assert len(fnd) == 1
    assert fnd[0]["data"]["ioc_counts"]["ipv4"] == 1
    store.close()

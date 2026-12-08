"""Disassembly and correlation tests."""
import struct
import threading
from pathlib import Path

import pytest

from malhound.db import Store
from malhound.disasm import disassemble_sample
from malhound.jobs import JobContext
from malhound.samples import import_sample
from malhound.analysis.static_analysis import run_static_analysis
from malhound.correlation.engine import correlate_sample


def make_pe_with_code(path: Path, code: bytes, imports: list[tuple[str, str]]):
    """PE32 with caller-supplied .text bytes and (dll, function) imports."""
    b = bytearray(0xA00)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", b, 0x84, 0x014C)
    struct.pack_into("<H", b, 0x86, 2)
    struct.pack_into("<H", b, 0x94, 224)
    struct.pack_into("<H", b, 0x96, 0x0102)
    o = 0x98
    struct.pack_into("<H", b, o, 0x10B)
    struct.pack_into("<I", b, o + 16, 0x1000)
    struct.pack_into("<I", b, o + 28, 0x400000)
    struct.pack_into("<I", b, o + 32, 0x1000)
    struct.pack_into("<I", b, o + 36, 0x200)
    struct.pack_into("<I", b, o + 56, 0x3000)
    struct.pack_into("<I", b, o + 60, 0x400)
    struct.pack_into("<H", b, o + 68, 3)
    struct.pack_into("<I", b, o + 92, 16)
    struct.pack_into("<I", b, o + 96 + 8, 0x2000)
    struct.pack_into("<I", b, o + 96 + 12, 40)
    s = 0x98 + 224
    b[s:s + 5] = b".text"
    struct.pack_into("<IIII", b, s + 8, 0x200, 0x1000, 0x200, 0x400)
    struct.pack_into("<I", b, s + 36, 0x60000020)
    b[s + 40:s + 46] = b".idata"
    struct.pack_into("<IIII", b, s + 48, 0x300, 0x2000, 0x300, 0x600)
    struct.pack_into("<I", b, s + 76, 0x40000040)
    b[0x400:0x400 + len(code)] = code

    # One descriptor per DLL, laid out at 0x600 (import dir RVA 0x2000).
    desc = 0x600
    ilt = 0x700
    namebuf = 0x740
    for idx, (dll, fn) in enumerate(imports):
        ilt_rva = 0x2100 + idx * 0x100
        name_rva = 0x2140 + idx * 0x100
        hn_rva = 0x2160 + idx * 0x100
        struct.pack_into("<IIII", b, desc + idx * 20, ilt_rva, 0, 0, name_rva)
        struct.pack_into("<I", b, desc + idx * 20 + 16, 0)  # FT unused
        struct.pack_into("<I", b, ilt + idx * 0x100, hn_rva)
        b[namebuf + idx * 0x100: namebuf + idx * 0x100 + len(dll)] = dll.encode()
        off = 0x760 + idx * 0x100
        struct.pack_into("<H", b, off, 0)
        b[off + 2: off + 2 + len(fn)] = fn.encode()
    path.write_bytes(bytes(b))
    return path


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "data")
    yield s
    s.close()


CODE = bytes([
    0x55,                    # push ebp        (prologue @ 0x401000)
    0x8B, 0xEC,              # mov ebp, esp
    0xE8, 0x04, 0, 0, 0,     # call 0x40100c
    0xEB, 0x02,              # jmp +2
    0x5D,                    # pop ebp
    0xC3,                    # ret
    0x55,                    # push ebp        (@ 0x40100c, call target)
    0x8B, 0xEC,
    0x5D,
    0xC3,
])


def test_disassembly_finds_functions_and_xrefs(tmp_path):
    pe = make_pe_with_code(tmp_path / "a.exe", CODE, [("KERNEL32.dll", "ExitProcess")])
    out = disassemble_sample(pe.read_bytes())
    assert out["instruction_count"] > 0
    kinds = {(f["va"], f["kind"]) for f in out["functions"]}
    assert ("0x401000", "entry_point") in kinds
    assert ("0x40100c", "call_target") in kinds
    ct = [f for f in out["functions"] if f["kind"] == "call_target"][0]
    assert ct["candidate"] is True
    assert "0x401003" in ct["called_from"]
    assert any(x["type"] == "jmp" for x in out["xrefs"])
    assert len(out["basic_blocks"]) >= 2
    assert out["limitations"]  # uncertainty is stated


def test_disassembly_rejects_non_pe(tmp_path):
    out = disassemble_sample(b"not a pe at all")
    assert out["functions"] == []
    assert out["limitations"]


def test_correlation_static_only_caps_confidence(store, tmp_path):
    pe = make_pe_with_code(tmp_path / "net.exe", CODE,
                           [("WS2_32.dll", "connect"), ("WS2_32.dll", "send")])
    inv = store.create_investigation("case")
    sid = import_sample(store, inv, pe)
    ctx = JobContext(store, store.job_create("static", "sample", sid),
                     threading.Event())
    run_static_analysis(store, ctx, sid)
    created = correlate_sample(store, sid)
    assert created
    hyps = store.hypotheses_for(sid)
    net = [h for h in hyps if h["kind"] == "possible_network_communication"]
    assert len(net) == 1
    net = net[0]
    assert net["source"] == "static"
    assert net["confidence"] == "indicator"  # MH1-EVD-001: never above indicator
    assert "not show" in net["confidence_basis"] or "indicator" in net["confidence_basis"]
    dirs = {e["direction"] for e in net["evidence"]}
    assert "supporting" in dirs and "missing" in dirs
    # re-correlation with unchanged evidence keeps the same hypothesis:
    # no new version, nothing superseded (MH1-EVD-004)
    again = correlate_sample(store, sid)
    assert again == [net["id"]]
    assert len(store.hypotheses_for(sid, include_superseded=True)) == len(hyps)


def test_correlation_with_runtime_events_upgrades(store, tmp_path):
    """X-8 should-not-escalate: a runtime event in a related category
    whose arguments match no static indicator stays an indicator."""
    pe = make_pe_with_code(tmp_path / "net.exe", CODE,
                           [("WS2_32.dll", "connect")])
    inv = store.create_investigation("case")
    sid = import_sample(store, inv, pe)
    ctx = JobContext(store, store.job_create("static", "sample", sid),
                     threading.Event())
    run_static_analysis(store, ctx, sid)
    # simulate a completed run with a network event whose arguments do
    # not match any static string
    rid = store.db.execute(
        "INSERT INTO analysis_runs (sample_id, vm_profile, status)"
        " VALUES (?, 'win10-analysis', 'completed')", (sid,)).lastrowid
    store.db.execute(
        "INSERT INTO runtime_events (run_id, ts, category, operation, args)"
        " VALUES (?, 1.0, 'network', 'connect', ?)",
        (rid, '{"host": "198.51.100.99", "port": 443}'))
    store.db.commit()
    correlate_sample(store, sid)
    net = [h for h in store.hypotheses_for(sid)
           if h["kind"] == "possible_network_communication"][0]
    assert net["confidence"] == "indicator"
    assert "arguments match" in net["confidence_basis"] or \
           "none of their arguments" in net["confidence_basis"]
    # runtime evidence rows cite real event records (MH1-EVD-002)
    rt = [e for e in net["evidence"] if e["ref_type"] == "runtime_event"]
    assert rt and all(e["ref_id"] is not None for e in rt)
    for e in rt:
        row = store.db.execute("SELECT 1 FROM runtime_events WHERE id=?",
                               (e["ref_id"],)).fetchone()
        assert row is not None


def test_no_imports_no_hypotheses(store, tmp_path):
    pe = make_pe_with_code(tmp_path / "plain.exe", CODE, [])
    inv = store.create_investigation("case")
    sid = import_sample(store, inv, pe)
    ctx = JobContext(store, store.job_create("static", "sample", sid),
                     threading.Event())
    run_static_analysis(store, ctx, sid)
    assert correlate_sample(store, sid) == []
    assert store.hypotheses_for(sid) == []


def test_pe_sweep_truncation_is_disclosed(tmp_path):
    """MH-010: the PE path stopped at the instruction cap silently."""
    from malhound.disasm import disassemble_sample
    pe = make_pe_with_code(tmp_path / "c.exe", b"\x90" * 64 + b"\xc3", [])
    r = disassemble_sample(pe.read_bytes(), max_instructions=10)
    assert r["instruction_count"] == 10
    assert any("instruction limit" in x for x in r["limitations"])
    full = disassemble_sample(pe.read_bytes())
    assert not any("instruction limit" in x for x in full["limitations"])


def test_arm64_pe_declined_not_misdecoded():
    # an ARM64 PE must be declined, never decoded as x86-64 garbage
    from pathlib import Path
    from malhound.disasm import disassemble_sample
    from malhound.rdisasm import recursive_disassemble
    arm = Path(__file__).parent.parent.parent / "corpus" / "benign" / "distlib-t64-arm.exe"
    if not arm.exists():
        import pytest
        pytest.skip("benign corpus not present")
    data = arm.read_bytes()
    lin = disassemble_sample(data)
    rec = recursive_disassemble(data)
    assert lin["functions"] == [] and rec["functions"] == []
    assert any("ARM64" in l and "wrong architecture" in l
               for l in lin["limitations"])
    assert any("ARM64" in l and "wrong architecture" in l
               for l in rec["limitations"])


def test_x86_pe_still_disassembles():
    from pathlib import Path
    from malhound.disasm import disassemble_sample
    x86 = Path(__file__).parent.parent.parent / "corpus" / "benign" / "distlib-w32.exe"
    if not x86.exists():
        import pytest
        pytest.skip("benign corpus not present")
    out = disassemble_sample(x86.read_bytes())
    assert out["functions"]

"""Recursive-descent disassembly tests: CFG edges, jump tables, coverage."""
from pathlib import Path

import pytest

from malhound.rdisasm import recursive_disassemble
from tests.test_disasm_correlation import make_pe_with_code

# Layout at VA 0x401000 (base 0x400000, .text rva 0x1000, raw 0x400):
#   401000: push ebp; mov ebp,esp
#   401003: cmp eax, eax
#   401005: je 0x401010        (cond: true -> 401010, false -> 401007)
#   401007: call 0x401020      (call + fallthrough)
#   40100c: mov eax, 1
#   401011: ret                (wait: je target 401010 -> overlap, adjust)
#   401010: ret
#   401020: push ebp; mov ebp,esp; xor eax,eax; ret
CODE = bytes([
    0x55,                    # 401000 push ebp
    0x8B, 0xEC,              # 401001 mov ebp, esp
    0x39, 0xC0,              # 401003 cmp eax, eax
    0x74, 0x09,              # 401005 je +9 -> 0x401010
    0xE8, 0x14, 0, 0, 0,     # 401007 call 0x401020
    0xB8, 1, 0, 0, 0,        # 40100c mov eax, 1
    0xC3,                    # 401011 ret  (jmp-free path; je target lands 401010)
    0x90,                    # 401012 pad
    0x90, 0x90, 0x90,
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90,                    # 401020? -> compute below
])


def _build_code():
    # Precise layout, assembled by hand with fixed offsets.
    b = bytearray(0x40)
    # 0x00: prologue
    b[0x00] = 0x55                       # push ebp
    b[0x01:0x03] = b"\x8B\xEC"           # mov ebp, esp
    b[0x03:0x05] = b"\x39\xC0"           # cmp eax, eax
    b[0x05:0x07] = b"\x74\x09"           # je +9 -> 0x401010
    b[0x07:0x0C] = b"\xE8\x14\x00\x00\x00"  # call 0x401020
    b[0x0C:0x11] = b"\xB8\x01\x00\x00\x00"  # mov eax, 1
    b[0x11] = 0xC3                       # ret
    # 0x10 target of je: xor eax,eax; ret  (lands inside mov? no: 0x10 is the
    # last byte of mov imm32 - deliberate overlap avoided by je -> 0x10? fix)
    # Use je target 0x12 instead:
    b[0x06] = 0x0B                       # je +0x0B -> 0x401012
    b[0x12] = 0x31; b[0x13] = 0xC0       # xor eax, eax
    b[0x14] = 0xC3                       # ret
    # 0x20: callee
    b[0x20] = 0x55                       # push ebp
    b[0x21:0x23] = b"\x8B\xEC"           # mov ebp, esp
    b[0x23:0x25] = b"\x31\xC0"           # xor eax, eax
    b[0x25] = 0xC3                       # ret
    return bytes(b)


def test_cfg_edges_and_functions(tmp_path):
    pe = make_pe_with_code(tmp_path / "cfg.exe", _build_code(), [])
    out = recursive_disassemble(pe.read_bytes())
    assert out["parse_status"] == "ok"
    kinds = {e["type"] for e in out["edges"]}
    assert "cond_true" in kinds and "cond_false" in kinds and "call" in kinds
    fstarts = {f["va"] for f in out["functions"]}
    assert "0x401000" in fstarts           # entry point
    assert "0x401020" in fstarts           # call target
    callee = [f for f in out["functions"] if f["va"] == "0x401020"][0]
    assert callee["candidate"] is True     # heuristic, labeled as such
    assert callee["blocks"]
    entry = [f for f in out["functions"] if f["va"] == "0x401000"][0]
    assert entry["candidate"] is False
    # conditional edge targets
    ct = [e for e in out["edges"] if e["type"] == "cond_true"]
    assert any(e["to"] == "0x401012" for e in ct)


def test_coverage_reported(tmp_path):
    pe = make_pe_with_code(tmp_path / "cov.exe", _build_code(), [])
    out = recursive_disassemble(pe.read_bytes())
    cov = out["coverage"]
    assert cov["executable_bytes"] > 0
    assert 0 < cov["reached_fraction"] < 1  # padding stays unreached
    assert "note" in cov


def test_jump_table_resolution(tmp_path):
    # jmp dword [eax*4 + table]; table holds two executable targets.
    b = bytearray(0x60)
    b[0x00:0x02] = b"\x31\xC0"           # xor eax, eax
    b[0x02:0x08] = b"\xFF\x24\x85\x50\x10\x40\x00"  # jmp [eax*4+0x401050]
    b[0x10] = 0xC3                       # 0x401010: ret (case 0)
    b[0x20] = 0xC3                       # 0x401020: ret (case 1)
    import struct
    struct.pack_into("<II", b, 0x50, 0x401010, 0x401020)
    pe = make_pe_with_code(tmp_path / "jt.exe", bytes(b), [])
    out = recursive_disassemble(pe.read_bytes())
    assert len(out["jump_tables"]) == 1
    jt = out["jump_tables"][0]
    assert jt["entry_count"] == 2
    assert jt["table_va"] == "0x401050"
    targets = {e["to"] for e in out["edges"] if e["type"] == "jump"}
    assert {"0x401010", "0x401020"} <= targets


def test_non_pe_refused(tmp_path):
    out = recursive_disassemble(b"garbage bytes, not a PE")
    assert out["functions"] == []
    assert out["limitations"]

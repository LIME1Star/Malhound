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


# -- register-relative (Go/MSVC) jump tables ------------------------------

import struct as _struct

from malhound.rdisasm import CFGBuilder, _Image


def _fake_image64(parts):
    """parts: [(name, va, bytes, perms)] -> _Image with base 0x140000000."""
    data = b"".join(p[2] for p in parts)
    st = {"optional_header": {"image_base": "0x140000000"}, "sections": []}
    off = 0
    for name, va, blob, perms in parts:
        st["sections"].append({
            "name": name, "virtual_address": hex(va - 0x140000000),
            "virtual_size": hex(len(blob)), "raw_offset": hex(off),
            "raw_size": hex(len(blob)), "permissions": perms})
        off += len(blob)
    return _Image(data, st)


def _regbase_code(target1=0x140001010, target2=0x140001020, bound=None):
    b = bytearray(0x80)
    i = 0
    if bound is not None:
        b[i:i+4] = b"\x48\x83\xF9" + bytes([bound])  # cmp rcx, bound
        i += 4
    # lea rdx, [rip+disp] -> table at section offset 0x50
    lea_va = 0x140001000 + i
    disp = 0x140001050 - (lea_va + 7)
    b[i:i+7] = b"\x48\x8D\x15" + _struct.pack("<i", disp)
    i += 7
    b[i:i+3] = b"\xFF\x24\xCA"  # jmp qword [rdx + rcx*8]
    b[0x10] = 0xC3              # case 0: ret
    b[0x20] = 0xC3              # case 1: ret
    _struct.pack_into("<QQ", b, 0x50, target1, target2)
    return bytes(b)


def test_register_relative_jump_table_resolved():
    img = _fake_image64([(".text", 0x140001000, _regbase_code(), "r-x")])
    b = CFGBuilder(img, True)
    b.descend([(0x140001000, "entry", False)])
    assert len(b.jump_tables) == 1
    jt = b.jump_tables[0]
    assert jt["table_va"] == "0x140001050"
    assert jt["entry_count"] == 2
    assert jt["resolution"] == "register-base"
    targets = {e["to"] for e in b.edges if e["type"] == "jump"}
    assert {"0x140001010", "0x140001020"} <= targets


def test_register_base_unknown_def_not_guessed():
    b_ = bytearray(0x80)
    b_[0:3] = b"\x48\x8B\x10"        # mov rdx, [rax]  (unknown def)
    b_[3:6] = b"\xFF\x24\xCA"        # jmp qword [rdx + rcx*8]
    img = _fake_image64([(".text", 0x140001000, bytes(b_), "r-x")])
    b = CFGBuilder(img, True)
    b.descend([(0x140001000, "entry", False)])
    assert b.jump_tables == []
    assert any(e["type"] == "indirect" for e in b.edges)


def test_case_bound_limits_entries():
    # table has 2 valid entries but cmp bounds the switch to 1 entry
    code = _regbase_code(bound=0)  # cmp rcx, 0 -> only entry 0 reachable
    img = _fake_image64([(".text", 0x140001000, code, "r-x")])
    b = CFGBuilder(img, True)
    b.descend([(0x140001000, "entry", False)])
    assert b.jump_tables[0]["entry_count"] == 1


def test_register_base_defined_in_predecessor_block():
    # block A: lea rdx,[rip+tab]; jmp 0x140001010 (falls to block B)
    # block B: jmp qword [rdx + rcx*8]  (base defined one hop back)
    b_ = bytearray(0x80)
    lea_va = 0x140001000
    disp = 0x140001050 - (lea_va + 7)
    b_[0:7] = b"\x48\x8D\x15" + _struct.pack("<i", disp)   # lea rdx,[rip+..]
    b_[7:12] = b"\xE9\x04\x00\x00\x00"                     # jmp +4 -> 0x1010
    b_[0x10:0x13] = b"\xFF\x24\xCA"                        # jmp [rdx+rcx*8]
    b_[0x20] = 0xC3                                        # case 0
    b_[0x28] = 0xC3                                        # case 1
    _struct.pack_into("<QQ", b_, 0x50, 0x140001020, 0x140001028)
    img = _fake_image64([(".text", 0x140001000, bytes(b_), "r-x")])
    b = CFGBuilder(img, True)
    b.descend([(0x140001000, "entry", False)])
    assert len(b.jump_tables) == 1
    assert b.jump_tables[0]["resolution"] == "register-base-pred"
    assert b.jump_tables[0]["entry_count"] == 2


def test_linear_seeding_reaches_uncalled_prologue(tmp_path):
    # Entry at 0x401000 returns immediately; an uncalled function with a
    # frame prologue sits at 0x401030. Only linear seeding can reach it.
    b = bytearray(b"\xcc" * 0x60)     # int3 padding, as real compilers emit
    b[0x00] = 0xC3                     # 0x401000: ret (entry reaches nothing)
    b[0x30] = 0x55                     # 0x401030: push ebp  (prologue seed)
    b[0x31:0x33] = b"\x8B\xEC"         # mov ebp, esp
    b[0x33:0x35] = b"\x31\xC0"         # xor eax, eax
    b[0x35] = 0xC3                     # ret
    pe = make_pe_with_code(tmp_path / "seed.exe", bytes(b), [])

    out_noseed = recursive_disassemble(pe.read_bytes(),
                                       seed_from_linear=False)
    assert all(int(f["va"], 16) != 0x401030 for f in out_noseed["functions"])

    out = recursive_disassemble(pe.read_bytes())
    seed_fn = [f for f in out["functions"] if int(f["va"], 16) == 0x401030]
    assert seed_fn, out["functions"]
    assert seed_fn[0]["candidate"] is True     # labeled heuristic, never guaranteed
    assert out["seeding"]["seeds_planted"] >= 1
    assert (out["coverage"]["reached_bytes"] >
            out_noseed["coverage"]["reached_bytes"])


def test_seeding_report_structure(tmp_path):
    pe = make_pe_with_code(tmp_path / "s.exe", _build_code(), [])
    out = recursive_disassemble(pe.read_bytes())
    assert out["seeding"]["enabled"] is True
    assert "linear_candidates" in out["seeding"]
    assert "note" in out["seeding"]


def test_seed_landing_mid_block_does_not_double_cover(tmp_path):
    # Block A spans 0x401000..0x401010; a prologue seed at 0x401030 jumps
    # into A's middle. Coverage must count those bytes once.
    b = bytearray(b"\xcc" * 0x60)
    b[0x00:0x0E] = b"\x90" * 14        # 0x401000: nops (block A body)
    b[0x0E] = 0xC3                     # 0x40100e: ret
    b[0x30] = 0x55                     # 0x401030: push ebp (prologue seed)
    b[0x31:0x33] = b"\x8B\xEC"         # mov ebp, esp
    b[0x33:0x38] = b"\xE9\xD0\xFF\xFF\xFF"  # jmp 0x401008 (mid-block A)
    pe = make_pe_with_code(tmp_path / "mid.exe", bytes(b), [])
    out = recursive_disassemble(pe.read_bytes())
    cov = out["coverage"]
    assert cov["reached_bytes"] <= cov["executable_bytes"]
    assert 0 < cov["reached_fraction"] <= 1.0
    holders = [blk for blk in out["blocks"]
               if int(blk["start"], 16) <= 0x401009 <= int(blk["end"], 16)]
    assert len(holders) == 1


def test_branch_into_mid_block_splits_it(tmp_path):
    # 0x401000: nops, then a call, then more code; a later function jumps
    # into the middle of the first block. The builder must split the
    # block at the branch target instead of emitting overlapping blocks.
    b = bytearray(b"\xcc" * 0x60)
    b[0x00:0x04] = b"\x90" * 4         # 0x401000: 4 nops
    b[0x04:0x09] = b"\xB8\x01\x00\x00\x00"  # mov eax, 1 (target 0x401006 lands inside)
    b[0x09] = 0xC3                     # ret
    b[0x30] = 0x55                     # 0x401030: push ebp (prologue seed)
    b[0x31:0x33] = b"\x8B\xEC"         # mov ebp, esp
    b[0x33:0x38] = b"\xE9\xCC\xFF\xFF\xFF"  # jmp 0x401004 (the mov, mid-block)
    pe = make_pe_with_code(tmp_path / "split.exe", bytes(b), [])
    out = recursive_disassemble(pe.read_bytes())
    starts = {blk["start"] for blk in out["blocks"]}
    assert "0x401004" in starts  # split happened
    # no instruction appears in two blocks
    from collections import Counter
    vas = Counter(i["va"] for blk in out["blocks"] for i in blk["instructions"])
    assert all(v == 1 for v in vas.values())
    # no duplicate (from, to) edge pairs
    pairs = Counter((e["from"], e["to"]) for e in out["edges"])
    assert all(v == 1 for v in pairs.values())
    # the split tail inherits the terminator's out-edge; the head gains
    # a fallthrough edge into the tail
    tails = [blk for blk in out["blocks"] if blk["instructions"]
             and blk["instructions"][-1]["mnemonic"] == "ret"]
    assert tails


def test_loop_instruction_is_a_conditional_branch(tmp_path):
    """MH-018: loop/loope/loopne were not treated as branches, so the
    loop back-edge was missing from the CFG."""
    from tests.test_disasm_correlation import make_pe_with_code
    code = (b"\xb9\x03\x00\x00\x00"   # mov ecx, 3
            b"\x90"                  # nop      <- loop target
            b"\xe2\xfd"              # loop -3
            b"\xc3")                 # ret
    pe = make_pe_with_code(tmp_path / "l.exe", code, [])
    out = recursive_disassemble(pe.read_bytes())
    types = {(e["type"]) for e in out["edges"]}
    assert "cond_true" in types and "cond_false" in types
    assert any(e["type"] == "cond_true" and int(e["to"], 16) == 0x401005
               for e in out["edges"]), out["edges"]


def test_split_keeps_function_ownership_and_edges_consistent(tmp_path):
    # Regression for the indexed split (edges-by-source, block->function):
    # the tail block must join the same function as the head, the head must
    # fall through into it, and every edge source must be a real block.
    b = bytearray(b"\xcc" * 0x60)
    b[0x00:0x04] = b"\x90" * 4
    b[0x04:0x09] = b"\xB8\x01\x00\x00\x00"
    b[0x09] = 0xC3
    b[0x30] = 0x55
    b[0x31:0x33] = b"\x8B\xEC"
    b[0x33:0x38] = b"\xE9\xCC\xFF\xFF\xFF"
    pe = make_pe_with_code(tmp_path / "split2.exe", bytes(b), [])
    out = recursive_disassemble(pe.read_bytes())
    owners = [f for f in out["functions"] if "0x401004" in f["blocks"]]
    assert len(owners) >= 1
    assert "0x401000" in owners[0]["blocks"]  # head and tail, same function
    edges = {(e["from"], e["to"]) for e in out["edges"]}
    assert ("0x401000", "0x401004") in edges  # head falls into tail
    starts = {blk["start"] for blk in out["blocks"]}
    assert all(e["from"] in starts for e in out["edges"]
               if e["from"] != "0x-1")


# -- .pdata (x64 exception directory) roots -------------------------------

def test_pdata_entries_become_function_roots(monkeypatch):
    import types

    import malhound.rdisasm as rd
    code = bytearray(b"\xcc" * 0x80)
    code[0x00] = 0xC3                      # entry: ret
    code[0x40:0x44] = b"\x31\xC0\x90\xC3"  # uncalled function, no prologue
    pd = _struct.pack("<III", 0x1040, 0x1044, 0x3000)
    pd += _struct.pack("<III", 0x1040, 0x1044, 0x3000)   # duplicate entry
    pd += _struct.pack("<III", 0x9000, 0x9004, 0x3000)   # not executable
    data = bytes(code) + pd
    st = {"pe32plus": True, "machine": "x86-64 (AMD64)",
             "machine_raw": "0x8664",
          "optional_header": {"image_base": "0x140000000",
                              "entry_point_rva": "0x1000"},
          "data_directories": [{"name": "exception", "rva": "0x2000",
                                "size": len(pd)}],
          "sections": [
              {"name": ".text", "virtual_address": "0x1000",
               "virtual_size": hex(len(code)), "raw_offset": "0x0",
               "raw_size": hex(len(code)), "permissions": "r-x"},
              {"name": ".pdata", "virtual_address": "0x2000",
               "virtual_size": hex(len(pd)), "raw_offset": hex(len(code)),
               "raw_size": hex(len(pd)), "permissions": "r--"}]}
    fake = types.SimpleNamespace(is_pe=True, status="ok", structure=st)
    monkeypatch.setattr(rd, "parse_pe", lambda _d: fake)
    out = rd.recursive_disassemble(data, seed_from_linear=False)
    fns = {int(f["va"], 16): f for f in out["functions"]}
    assert 0x140001040 in fns and fns[0x140001040]["kind"] == "pdata_function"
    assert out["pdata_roots"] == {"present": True, "entries": 3, "rooted": 1}
    # without the directory the uncalled function stays unreached
    st["data_directories"] = []
    out2 = rd.recursive_disassemble(data, seed_from_linear=False)
    assert 0x140001040 not in {int(f["va"], 16) for f in out2["functions"]}
    assert out2["pdata_roots"]["present"] is False


def test_block_ownership_follows_reachability_not_address_proximity():
    """F3: a block reached only from function A is A's, even when it sits
    above function B's start (the old nearest-start rule gave it to B)."""
    from malhound import rdisasm

    b = object.__new__(rdisasm.CFGBuilder)
    b.blocks = {
        0x1000: {"start": "0x1000", "end": "0x1005",
                 "instructions": [{"va": "0x1000", "mnemonic": "jmp",
                                   "operands": "0x2010", "bytes": "e90b100000"}]},
        0x2010: {"start": "0x2010", "end": "0x2011",
                 "instructions": [{"va": "0x2010", "mnemonic": "ret",
                                   "operands": "", "bytes": "c3"}]},
    }
    b.edges = [{"from": "0x1000", "to": "0x2010", "type": "jump"}]
    b.functions = {
        0x1000: {"va": "0x1000", "blocks": ["0x1000"], "candidate": False},
        0x2000: {"va": "0x2000", "blocks": ["0x2010"], "candidate": False},
    }
    b.limitations = []
    b._block_fn = {"0x1000": 0x1000, "0x2010": 0x2000}

    b._finalize_ownership()

    assert b.functions[0x1000]["blocks"] == ["0x1000", "0x2010"]
    assert b.functions[0x2000]["blocks"] == []
    assert b.functions[0x2000]["entry_block"] is False
    assert b.functions[0x2000]["completeness"]["blocks_total"] == 0
    assert b.functions[0x1000]["ownership"] == "reachable"
    assert b.ownership["reassigned"] == 1

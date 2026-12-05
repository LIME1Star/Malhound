"""0.6.0: register calls resolved only through a single dominating import load."""
from malhound.graphsem import resolve_register_calls

SLOT = 0x403000
IAT = {SLOT: ("ws2_32.dll", "connect")}


def I(va, mn, ops=""):
    return {"va": hex(va), "mnemonic": mn, "operands": ops, "bytes": "90"}


def blk(start, ins):
    return {"start": hex(start), "end": hex(start + 0x10), "instructions": ins}


def edge(a, b, t="jump"):
    return {"from": hex(a), "to": hex(b), "type": t}


def run(blocks, edges):
    bm = {b["start"]: b for b in blocks}
    fn = [{"va": blocks[0]["start"], "blocks": [b["start"] for b in blocks]}]
    return resolve_register_calls(fn, bm, edges, IAT)


def test_single_def_in_same_block_resolves():
    b = [blk(0x1000, [I(0x1000, "mov", "esi, dword ptr [0x403000]"),
                      I(0x1006, "call", "esi"), I(0x1008, "ret")])]
    r = run(b, [])
    assert r["0x1006"]["slot"] == SLOT


def test_def_in_dominating_block_resolves():
    b = [blk(0x1000, [I(0x1000, "mov", "esi, dword ptr [0x403000]")]),
         blk(0x1010, [I(0x1010, "call", "esi"), I(0x1012, "ret")])]
    assert "0x1010" in run(b, [edge(0x1000, 0x1010)])


def test_def_on_one_branch_only_is_refused():
    b = [blk(0x1000, [I(0x1000, "test", "eax, eax"), I(0x1002, "je", "0x1020")]),
         blk(0x1010, [I(0x1010, "mov", "esi, dword ptr [0x403000]")]),
         blk(0x1020, [I(0x1020, "call", "esi"), I(0x1022, "ret")])]
    e = [edge(0x1000, 0x1010, "cond_false"), edge(0x1000, 0x1020, "cond_true"),
         edge(0x1010, 0x1020)]
    assert run(b, e) == {}


def test_second_write_cancels():
    b = [blk(0x1000, [I(0x1000, "mov", "esi, dword ptr [0x403000]"),
                      I(0x1006, "mov", "esi, eax"),
                      I(0x1008, "call", "esi"), I(0x100a, "ret")])]
    assert run(b, []) == {}


def test_pop_outside_returning_block_cancels_but_epilogue_pop_does_not():
    cancel = [blk(0x1000, [I(0x1000, "mov", "esi, dword ptr [0x403000]"),
                           I(0x1006, "pop", "esi"),
                           I(0x1008, "call", "esi"), I(0x100a, "jmp", "0x1000")])]
    assert run(cancel, []) == {}
    ok = [blk(0x1000, [I(0x1000, "mov", "esi, dword ptr [0x403000]"),
                       I(0x1006, "call", "esi")]),
          blk(0x1010, [I(0x1010, "pop", "esi"), I(0x1011, "ret")])]
    assert "0x1006" in run(ok, [edge(0x1000, 0x1010)])


def test_slot_not_in_iat_or_volatile_register_not_resolved():
    b = [blk(0x1000, [I(0x1000, "mov", "esi, dword ptr [0x409999]"),
                      I(0x1006, "call", "esi")])]
    assert run(b, []) == {}
    v = [blk(0x1000, [I(0x1000, "mov", "eax, dword ptr [0x403000]"),
                      I(0x1006, "call", "eax")])]
    assert run(v, []) == {}

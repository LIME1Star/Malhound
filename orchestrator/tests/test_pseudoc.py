"""Stage-1 pseudo-C lifting tests."""
from malhound.pseudoc import lift_function, lift_instruction


def ins(va, mn, ops=""):
    return {"va": va, "mnemonic": mn, "operands": ops}


def test_mov_to_register_and_stack_var():
    assert lift_instruction(ins("0x1", "mov", "eax, 0x5")) == "eax = 0x5;"
    assert lift_instruction(
        ins("0x2", "mov", "dword ptr [esp + 0xc], esi")) == "var_0C = esi;"
    assert lift_instruction(
        ins("0x3", "mov", "edi, dword ptr [ebp - 0x4]")) == "edi = var_04;"


def test_arithmetic_ops():
    assert lift_instruction(ins("0x1", "xor", "esi, esi")) == "esi ^= esi;"
    assert lift_instruction(ins("0x1", "add", "eax, 0x10")) == "eax += 0x10;"


def test_prologue_and_stack_reservation_omitted():
    assert lift_instruction(ins("0x1", "push", "ebp")) == ""
    assert lift_instruction(ins("0x1", "mov", "ebp, esp")) == ""
    assert lift_instruction(ins("0x1", "sub", "esp, 0x20")) == ""
    assert lift_instruction(ins("0x1", "ret")) == "return;"


def test_direct_call_lifted_indirect_call_honest():
    assert lift_instruction(ins("0x1", "call", "0x40101b")) == \
        "sub_0040101B();"
    line = lift_instruction(
        ins("0x1", "call", "dword ptr [0x408118]"))
    assert line.startswith("/* asm:")
    assert "indirect call" in line


def test_unrecognized_never_mistranslated():
    line = lift_instruction(ins("0x1", "cmpxchg", "dword ptr [eax], ebx"))
    assert line.startswith("/* asm:")
    assert "cmpxchg" in line


def test_lift_function_header_is_honest():
    out = lift_function("sub_00401000", [
        ins("0x401000", "push", "esi"),
        ins("0x401001", "xor", "esi, esi"),
        ins("0x401002", "cmp", "dword ptr [esp + 0xc], esi"),
        ins("0x401006", "ret"),
    ])
    assert out.startswith("void sub_00401000(void) {")
    assert "no type recovery" in out
    assert "esi ^= esi;" in out
    assert "return;" in out
    # cmp is not stage-1: preserved as an asm comment, not dropped
    assert "/* asm: cmp" in out
    assert "lifted 2/4" in out


def test_run_pseudoc_action(tmp_path, monkeypatch):
    import json
    from malhound.cli import dispatch
    from malhound.db import Store
    from malhound.samples import import_sample
    from tests.test_orchestrator import make_min_pe
    store = Store(tmp_path / "data")
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    monkeypatch.setenv("MALHOUND_DATA", str(store.root))
    dispatch("run_disassembly", {"sample_id": sid})
    res = dispatch("run_pseudoc", {"sample_id": sid})
    assert res["available"] is True
    assert res["stage"] == 1
    assert any("sub_00401000" == k for k in res["pseudocode"])
    fnd = [f for f in store.findings_for(sid, "disasm")
           if f["kind"] == "pseudoc"]
    assert len(fnd) == 1
    assert fnd[0]["data"]["limitations"]
    store.close()


def test_run_pseudoc_requires_disasm(tmp_path, monkeypatch):
    from malhound.cli import dispatch
    from malhound.db import Store
    from malhound.samples import import_sample
    from tests.test_orchestrator import make_min_pe
    store = Store(tmp_path / "data")
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    monkeypatch.setenv("MALHOUND_DATA", str(store.root))
    res = dispatch("run_pseudoc", {"sample_id": sid})
    assert res["available"] is False
    assert "run_disassembly" in res["note"]
    store.close()

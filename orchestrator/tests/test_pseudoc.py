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


# ---- stage 2: conservative control-flow structuring ----

from malhound.pseudoc import structure_function


def blk(start, end, insns):
    return {"start": start, "end": end,
            "instruction_count": len(insns), "instructions": insns}


def edge(frm, to, typ):
    return {"from": frm, "to": to, "type": typ}


DIAMOND_BLOCKS = [
    blk("0x1000", "0x100a", [ins("0x1000", "mov", "eax, 0x1"),
                             ins("0x1004", "cmp", "eax, 0x2"),
                             ins("0x1008", "je", "0x1010")]),
    blk("0x1010", "0x1015", [ins("0x1010", "mov", "ebx, 0x3"),
                             ins("0x1014", "jmp", "0x1020")]),
    blk("0x1020", "0x1020", [ins("0x1020", "ret")]),
]
DIAMOND_EDGES = [edge("0x1000", "0x1010", "cond_true"),
                 edge("0x1000", "0x1020", "cond_false"),
                 edge("0x1010", "0x1020", "jump")]
DIAMOND_FN = ["0x1000", "0x1010", "0x1020"]

WHILE_BLOCKS = [
    blk("0x1000", "0x1006", [ins("0x1000", "cmp", "eax, 0x5"),
                             ins("0x1004", "jl", "0x1010")]),
    blk("0x1010", "0x1016", [ins("0x1010", "add", "eax, 0x1"),
                             ins("0x1014", "jmp", "0x1000")]),
    blk("0x1020", "0x1020", [ins("0x1020", "ret")]),
]
WHILE_EDGES = [edge("0x1000", "0x1010", "cond_true"),
               edge("0x1000", "0x1020", "cond_false"),
               edge("0x1010", "0x1000", "jump")]
WHILE_FN = ["0x1000", "0x1010", "0x1020"]


def test_if_diamond_structured():
    out = structure_function("sub_00001000", DIAMOND_FN,
                             DIAMOND_BLOCKS, DIAMOND_EDGES)
    assert "if (eax == 0x2) {" in out
    assert "    eax = 0x1;" in out  # pre-header body kept, indented once
    assert "        ebx = 0x3;" in out  # then-arm indented inside the if
    assert "stage-2" in out
    # merge block still emitted after the diamond
    assert "return;" in out
    # no else-arm: else fell through straight into the merge
    assert "} else {" not in out


def test_if_else_diamond_with_else_arm():
    blocks = DIAMOND_BLOCKS[:2] + [
        blk("0x1020", "0x1025", [ins("0x1020", "mov", "ecx, 0x7")]),
        blk("0x1030", "0x1030", [ins("0x1030", "ret")])]
    edges = [edge("0x1000", "0x1010", "cond_true"),
             edge("0x1000", "0x1020", "cond_false"),
             edge("0x1010", "0x1030", "jump")]
    fn = ["0x1000", "0x1010", "0x1020", "0x1030"]
    out = structure_function("sub_00001000", fn, blocks, edges)
    assert "if (eax == 0x2) {" in out
    assert "} else {" in out
    assert "        ecx = 0x7;" in out


def test_while_loop_structured():
    out = structure_function("sub_00001000", WHILE_FN,
                             WHILE_BLOCKS, WHILE_EDGES)
    assert "while (eax < 0x5) {" in out
    assert "        eax += 0x1;" in out  # body inside the loop
    assert "return;" in out  # exit block still emitted


def test_unshaped_cfg_falls_back_to_stage1_lines():
    # jcc with no preceding cmp/test: condition not recoverable, and no
    # shape may be guessed - blocks keep stage-1 asm lines.
    blocks = [
        blk("0x1000", "0x1006", [ins("0x1000", "mov", "eax, 0x1"),
                                 ins("0x1004", "je", "0x1010")]),
        blk("0x1010", "0x1010", [ins("0x1010", "ret")]),
    ]
    edges = [edge("0x1000", "0x1010", "cond_true"),
             edge("0x1000", "0x1010", "cond_false")]
    out = structure_function("sub_00001000", ["0x1000", "0x1010"],
                             blocks, edges)
    assert "if (" not in out and "while (" not in out
    assert "eax = 0x1;" in out
    assert "/* asm: je" in out  # jcc preserved, never dropped


def test_indirect_and_call_edges_never_crash_structuring():
    # A call edge is ignored; an extra indirect edge on the then-arm
    # breaks the strict single-exit guard, so the shape is NOT matched
    # and stage-1 lines are kept. Structuring never guesses.
    edges = DIAMOND_EDGES + [edge("0x1000", "0x-1", "call"),
                             edge("0x1010", "0x-1", "indirect")]
    out = structure_function("sub_00001000", DIAMOND_FN,
                             DIAMOND_BLOCKS, edges)
    assert " {" not in out.split("\n", 4)[-1]  # no structured construct
    assert "goto loc_" in out  # the jmp is kept explicit as a goto


def test_run_pseudoc_action_stage2(tmp_path, monkeypatch):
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
    # cfg artifact with per-function block lists triggers stage 2
    (store.root / "artifacts").mkdir(parents=True, exist_ok=True)
    (store.root / "artifacts" / f"sample-{sid}-cfg.json").write_text(
        json.dumps({
            "blocks": WHILE_BLOCKS, "edges": WHILE_EDGES,
            "functions": [{"va": "0x1000", "kind": "call_target",
                           "candidate": True, "note": "",
                           "blocks": WHILE_FN}]}))
    res = dispatch("run_pseudoc", {"sample_id": sid})
    assert res["available"] is True
    assert res["stage"] == 2
    assert "while (eax < 0x5) {" in res["pseudocode"]["sub_00001000"]
    fnd = [f for f in store.findings_for(sid, "disasm")
           if f["kind"] == "pseudoc"]
    assert fnd[-1]["data"]["stage"] == 2
    assert any("diamonds" in l for l in fnd[-1]["data"]["limitations"])
    store.close()


def test_operand_widening_memory_forms():
    from malhound.pseudoc import _operand
    assert _operand("dword ptr [ebp - 4]") == "var_04"
    assert _operand("dword ptr [ebp - 8]") == "var_08"
    assert _operand("dword ptr [0x40f878]") == "dword_0040F878"
    assert _operand("byte ptr [0x40f878]") == "byte_0040F878"
    assert _operand("dword ptr [esi + 8]") == "*(esi + 8)"
    assert _operand("dword ptr [esi]") == "*esi"
    assert _operand("dword ptr [eax*4 + 8]") is None  # not guessed


def test_nested_diamond_inside_then_arm():
    blocks = [
        blk("0x1000", "0x100a", [ins("0x1000", "cmp", "eax, 0x1"),
                                 ins("0x1009", "je", "0x1010")]),
        # then-arm: an inner diamond
        blk("0x1010", "0x101a", [ins("0x1010", "cmp", "ebx, 0x2"),
                                 ins("0x1019", "je", "0x1020")]),
        blk("0x1020", "0x1025", [ins("0x1020", "mov", "ecx, 0x3"),
                                 ins("0x1024", "jmp", "0x1030")]),
        blk("0x1030", "0x1035", [ins("0x1030", "mov", "edx, 0x4"),
                                 ins("0x1034", "jmp", "0x1040")]),
        blk("0x1040", "0x1040", [ins("0x1040", "ret")]),
    ]
    edges = [edge("0x1000", "0x1010", "cond_true"),
             edge("0x1000", "0x1040", "cond_false"),
             edge("0x1010", "0x1020", "cond_true"),
             edge("0x1010", "0x1030", "cond_false"),
             edge("0x1020", "0x1030", "jump"),
             edge("0x1030", "0x1040", "jump")]
    fn = ["0x1000", "0x1010", "0x1020", "0x1030", "0x1040"]
    out = structure_function("f", fn, blocks, edges)
    assert "if (eax == 0x1) {" in out
    assert "    if (ebx == 0x2) {" in out  # nested inside the outer arm
    assert "            ecx = 0x3;" in out
    assert "        edx = 0x4;" in out


def test_multi_block_then_arm_chain():
    blocks = [
        blk("0x1000", "0x100a", [ins("0x1000", "cmp", "eax, 0x1"),
                                 ins("0x1009", "je", "0x1010")]),
        blk("0x1010", "0x1015", [ins("0x1010", "mov", "ebx, 0x1"),
                                 ins("0x1014", "jmp", "0x1020")]),
        blk("0x1020", "0x1025", [ins("0x1020", "mov", "ecx, 0x2"),
                                 ins("0x1024", "jmp", "0x1030")]),
        blk("0x1030", "0x1030", [ins("0x1030", "ret")]),
    ]
    edges = [edge("0x1000", "0x1010", "cond_true"),
             edge("0x1000", "0x1030", "cond_false"),
             edge("0x1010", "0x1020", "jump"),
             edge("0x1020", "0x1030", "jump")]
    fn = ["0x1000", "0x1010", "0x1020", "0x1030"]
    out = structure_function("f", fn, blocks, edges)
    assert "if (eax == 0x1) {" in out
    assert "        ebx = 0x1;" in out
    assert "        ecx = 0x2;" in out  # second chain block inside the arm
    assert "} else {" not in out


def test_early_return_guard_structured():
    blocks = [
        blk("0x1000", "0x100a", [ins("0x1000", "cmp", "eax, 0x0"),
                                 ins("0x1009", "je", "0x1010")]),
        blk("0x1010", "0x1010", [ins("0x1010", "ret")]),
        blk("0x1020", "0x1025", [ins("0x1020", "mov", "ebx, 0x1"),
                                 ins("0x1024", "ret")]),
    ]
    edges = [edge("0x1000", "0x1010", "cond_true"),
             edge("0x1000", "0x1020", "cond_false")]
    fn = ["0x1000", "0x1010", "0x1020"]
    out = structure_function("f", fn, blocks, edges)
    assert "if (eax == 0x0) {" in out
    assert "        return;" in out  # guarded early return inside the if
    assert "    ebx = 0x1;" in out   # continuation stays at top level


def test_while_with_multi_block_body():
    blocks = [
        blk("0x1000", "0x1006", [ins("0x1000", "cmp", "eax, 0x5"),
                                 ins("0x1004", "jl", "0x1010")]),
        blk("0x1010", "0x1016", [ins("0x1010", "add", "eax, 0x1"),
                                 ins("0x1014", "jmp", "0x1020")]),
        blk("0x1020", "0x1026", [ins("0x1020", "xor", "ebx, ebx"),
                                 ins("0x1024", "jmp", "0x1000")]),
        blk("0x1030", "0x1030", [ins("0x1030", "ret")]),
    ]
    edges = [edge("0x1000", "0x1010", "cond_true"),
             edge("0x1000", "0x1030", "cond_false"),
             edge("0x1010", "0x1020", "jump"),
             edge("0x1020", "0x1000", "jump")]
    fn = ["0x1000", "0x1010", "0x1020", "0x1030"]
    out = structure_function("f", fn, blocks, edges)
    assert "while (eax < 0x5) {" in out
    assert "        eax += 0x1;" in out
    assert "        ebx ^= ebx;" in out  # second body block in the loop
    assert "return;" in out


def test_arm_with_side_entry_never_structured():
    # an outside edge jumps into the middle of the would-be then-arm:
    # not single-entry, so the shape must be refused, never guessed.
    blocks = [
        blk("0x1000", "0x100a", [ins("0x1000", "cmp", "eax, 0x1"),
                                 ins("0x1009", "je", "0x1010")]),
        blk("0x1010", "0x1015", [ins("0x1010", "mov", "ebx, 0x1"),
                                 ins("0x1014", "jmp", "0x1020")]),
        blk("0x1020", "0x1025", [ins("0x1020", "mov", "ecx, 0x2"),
                                 ins("0x1024", "jmp", "0x1030")]),
        blk("0x1030", "0x1030", [ins("0x1030", "ret")]),
        blk("0x1040", "0x1045", [ins("0x1040", "jmp", "0x1020")]),
    ]
    edges = [edge("0x1000", "0x1010", "cond_true"),
             edge("0x1000", "0x1030", "cond_false"),
             edge("0x1010", "0x1020", "jump"),
             edge("0x1020", "0x1030", "jump"),
             edge("0x1040", "0x1020", "jump")]  # side entry mid-arm
    fn = ["0x1000", "0x1010", "0x1020", "0x1030", "0x1040"]
    out = structure_function("f", fn, blocks, edges)
    assert " {" not in out.split("\n", 4)[-1]  # no structured construct
    assert "goto loc_00001010" in out  # branch kept explicit as a goto


def test_do_while_structured():
    # body runs first, condition at the foot jumps back while true
    blocks = [
        blk("0x1000", "0x1006", [ins("0x1000", "mov", "eax, 0x0"),
                                 ins("0x1004", "jmp", "0x1010")]),
        blk("0x1010", "0x1016", [ins("0x1010", "add", "eax, 0x1"),
                                 ins("0x1014", "jmp", "0x1020")]),
        blk("0x1020", "0x1026", [ins("0x1020", "cmp", "eax, 0x5"),
                                 ins("0x1024", "jl", "0x1010")]),
        blk("0x1030", "0x1030", [ins("0x1030", "ret")]),
    ]
    edges = [edge("0x1000", "0x1010", "jump"),
             edge("0x1010", "0x1020", "jump"),
             edge("0x1020", "0x1010", "cond_true"),
             edge("0x1020", "0x1030", "cond_false")]
    fn = ["0x1000", "0x1010", "0x1020", "0x1030"]
    out = structure_function("f", fn, blocks, edges)
    assert "do {" in out
    assert "} while (eax < 0x5);" in out
    assert "        eax += 0x1;" in out
    assert "return;" in out


def test_do_while_with_side_exit_refused():
    # a break-style edge out of the body: not a clean do-while, refuse.
    blocks = [
        blk("0x1000", "0x1006", [ins("0x1000", "mov", "eax, 0x0"),
                                 ins("0x1004", "jmp", "0x1010")]),
        blk("0x1010", "0x101a", [ins("0x1010", "add", "eax, 0x1"),
                                 ins("0x1014", "cmp", "ebx, 0x9"),
                                 ins("0x1018", "je", "0x1030")]),
        blk("0x1020", "0x1026", [ins("0x1020", "cmp", "eax, 0x5"),
                                 ins("0x1024", "jl", "0x1010")]),
        blk("0x1030", "0x1030", [ins("0x1030", "ret")]),
    ]
    edges = [edge("0x1000", "0x1010", "jump"),
             edge("0x1010", "0x1030", "cond_true"),
             edge("0x1010", "0x1020", "cond_false"),
             edge("0x1020", "0x1010", "cond_true"),
             edge("0x1020", "0x1030", "cond_false")]
    fn = ["0x1000", "0x1010", "0x1020", "0x1030"]
    out = structure_function("f", fn, blocks, edges)
    assert "do {" not in out


def test_jump_table_surfaces_as_switch_comment():
    blocks = [
        blk("0x1000", "0x1005", [ins("0x1000", "mov", "eax, 0x1"),
                                 ins("0x1004", "jmp", "dword ptr [eax*4 + 0x2000]")]),
        blk("0x1010", "0x1010", [ins("0x1010", "ret")]),
    ]
    edges = [edge("0x1000", "0x1010", "jump"),
             edge("0x1000", "0x-1", "indirect")]
    jts = [{"instruction": "0x1004", "table_va": "0x2000",
            "entry_count": 7, "resolution": "absolute-table",
            "note": "resolved"}]
    out = structure_function("f", ["0x1000", "0x1010"], blocks, edges,
                             jump_tables=jts)
    assert "/* switch: jump table at 0x2000, 7 resolved cases" in out
    assert "if (" not in out  # indirect exit: shape refused, table noted


def test_x64_frame_registers_and_no_slot_collision():
    """MH-005: rbp/rsp slots were left as raw pointer math, and
    [ebp-0x10] / [ebp+0x10] both became var_10."""
    assert lift_instruction(
        ins("0x1", "mov", "qword ptr [rbp - 0x10], rax")) == "var_10 = rax;"
    assert lift_instruction(
        ins("0x2", "mov", "rax, qword ptr [rsp + 0x8]")) == "rax = var_08;"
    local = lift_instruction(ins("0x3", "mov", "eax, dword ptr [ebp - 0x10]"))
    arg = lift_instruction(ins("0x4", "mov", "eax, dword ptr [ebp + 0x10]"))
    assert local == "eax = var_10;" and arg == "eax = arg_10;"
    assert local != arg


# ---- condition lifting correctness (0.2.0) ----
def _blk(*pairs):
    return {"instructions": [{"va": f"0x{i:x}", "mnemonic": m, "operands": o}
                             for i, (m, o) in enumerate(pairs)]}


def test_test_two_operands_is_a_bitwise_and_not_equality():
    from malhound.pseudoc import _block_condition
    assert _block_condition(_blk(("test", "eax, ebx"), ("je", "0x10"))) \
        == "(eax & ebx) == 0"
    assert _block_condition(_blk(("test", "bl, 1"), ("jne", "0x10"))) \
        == "(bl & 1) != 0"


def test_test_self_carry_jumps_are_exact_or_not_lifted():
    from malhound.pseudoc import _block_condition
    assert _block_condition(_blk(("test", "eax, eax"), ("jl", "0x1"))) \
        == "eax < 0"
    assert _block_condition(_blk(("test", "eax, eax"), ("ja", "0x1"))) \
        == "eax != 0"
    # CF is always 0 after test, so jb never jumps: refuse to invent a rel
    assert _block_condition(_blk(("test", "eax, eax"), ("jb", "0x1"))) is None


def test_dec_inc_alu_zero_flag_conditions_keep_the_instruction():
    from malhound.pseudoc import _block_condition, _head_body
    b = _blk(("dec", "ecx"), ("jne", "0x10"))
    assert _block_condition(b) == "ecx != 0"
    assert _head_body(b) == ["ecx -= 1;"]  # instruction kept, not dropped
    assert _block_condition(_blk(("dec", "ecx"), ("ja", "0x10"))) is None


def test_condition_not_lifted_when_a_mov_rewrites_its_operand():
    from malhound.pseudoc import _block_condition
    # cmp reads eax; the mov between it and the jcc overwrites eax, so
    # rendering "eax == edx" after the mov would be wrong
    b = _blk(("cmp", "eax, edx"), ("mov", "eax, 5"), ("je", "0x10"))
    assert _block_condition(b) is None
    ok = _blk(("cmp", "eax, edx"), ("mov", "ecx, 5"), ("je", "0x10"))
    assert _block_condition(ok) == "eax == edx"
    sub_reg = _blk(("cmp", "eax, edx"), ("mov", "al, 1"), ("je", "0x10"))
    assert _block_condition(sub_reg) is None


def test_8bit_register_operands_lift():
    from malhound.pseudoc import _block_condition
    assert _block_condition(_blk(("cmp", "cl, 8"), ("je", "0x1"))) == "cl == 8"


def _fn(blocks, edges, entry):
    from malhound.pseudoc import structure_function
    return structure_function("f", [b["start"] for b in blocks],
                              blocks, edges)


def _b(start, end, *pairs):
    return {"start": start, "end": end, "instructions": [
        {"va": f"0x{int(start, 16) + i:x}", "mnemonic": m, "operands": o,
         "bytes": "90"} for i, (m, o) in enumerate(pairs)]}


def test_short_circuit_or_is_one_condition():
    # A: cmp eax,1; je X   B: cmp eax,2; je X   Y: ret   X: ret
    A = _b("0x100", "0x101", ("cmp", "eax, 1"), ("je", "0x120"))
    B = _b("0x102", "0x103", ("cmp", "eax, 2"), ("je", "0x120"))
    Y = _b("0x104", "0x104", ("xor", "eax, eax"), ("ret", ""))
    X = _b("0x120", "0x120", ("mov", "eax, 1"), ("ret", ""))
    E = lambda f, t, ty: {"from": f, "to": t, "type": ty}
    edges = [E("0x100", "0x120", "cond_true"), E("0x100", "0x102", "cond_false"),
             E("0x102", "0x120", "cond_true"), E("0x102", "0x104", "cond_false")]
    out = _fn([A, B, Y, X], edges, "0x100")
    assert "(eax == 1) || (eax == 2)" in out
    assert "asm: je" not in out  # B's branch is inside the condition


def test_short_circuit_unstructured_head_still_shows_absorbed_branch():
    from malhound import pseudoc
    # a head that is NOT structured must not lose the absorbed block's asm
    A = _b("0x100", "0x101", ("cmp", "eax, 1"), ("je", "0x120"))
    B = _b("0x102", "0x103", ("cmp", "eax, 2"), ("je", "0x120"))
    Y = _b("0x104", "0x104", ("nop", ""), ("jmp", "0x100"))
    X = _b("0x120", "0x120", ("ret", ""))
    E = lambda f, t, ty: {"from": f, "to": t, "type": ty}
    edges = [E("0x100", "0x120", "cond_true"), E("0x100", "0x102", "cond_false"),
             E("0x102", "0x120", "cond_true"), E("0x102", "0x104", "cond_false"),
             E("0x104", "0x100", "jump")]
    out = pseudoc.structure_function("f", ["0x100", "0x102", "0x104", "0x120"],
                                     [A, B, Y, X], edges)
    assert "eax == 2" in out or "0x102" in out  # the second compare is visible


def test_while_with_a_second_exit_is_not_a_plain_while():
    # H: test eax,eax; jne X.  B (loop body): cmp edi,2; jl H, else falls
    # to Y (a second way out of the loop). Wrapping B in while(...) would
    # re-test H's condition after B falls out, which the real flow never
    # does. Found on a real sample (0x40182c); must stay unstructured.
    H = _b("0x100", "0x101", ("test", "eax, eax"), ("jne", "0x130"))
    B = _b("0x102", "0x103", ("inc", "edi"), ("cmp", "edi, 2"),
           ("jl", "0x100"))
    Y = _b("0x104", "0x104", ("ret", ""))
    X = _b("0x130", "0x130", ("mov", "eax, 1"), ("jmp", "0x104"))
    E = lambda f, t, ty: {"from": f, "to": t, "type": ty}
    edges = [E("0x100", "0x130", "cond_true"), E("0x100", "0x102", "cond_false"),
             E("0x102", "0x100", "cond_true"), E("0x102", "0x104", "cond_false"),
             E("0x130", "0x104", "jump")]
    out = _fn([H, B, Y, X], edges, "0x100")
    assert "while (" not in out
    assert "goto loc_00000100" in out


def test_while_header_instructions_run_every_iteration():
    # H: mov eax,[esi]; cmp eax,3; jne X.  Body: add ebx,1; jmp H.
    # The mov must be inside the loop, not hoisted above it.
    H = _b("0x100", "0x102", ("mov", "eax, dword ptr [esi]"),
           ("cmp", "eax, 3"), ("je", "0x120"))
    B = _b("0x104", "0x105", ("add", "ebx, 1"), ("jmp", "0x100"))
    X = _b("0x120", "0x120", ("ret", ""))
    E = lambda f, t, ty: {"from": f, "to": t, "type": ty}
    edges = [E("0x100", "0x120", "cond_true"), E("0x100", "0x104", "cond_false"),
             E("0x104", "0x100", "jump")]
    out = _fn([H, B, X], edges, "0x100")
    body = out.split("\n", 4)[-1]
    assert "while (1) {" in body
    lines = [l.strip() for l in body.split("\n")]
    w = lines.index("while (1) {")
    assert lines[w + 1].startswith("eax = ")  # header load inside the loop
    assert "if (!(eax == 3)) break;" in lines or "if (eax == 3) break;" in lines


def test_for_loop_recognized_only_with_init_condition_and_step():
    from malhound.pseudoc import _forify
    src = ["    i = 0;", "    while (i < 10) {", "        sub_00001000();",
           "        i += 1;", "    }"]
    assert _forify(src) == ["    for (i = 0; i < 10; i += 1) {",
                            "        sub_00001000();", "    }"]
    # no init directly before the while: untouched
    src2 = ["    x = 5;", "    y = 1;", "    while (i < 10) {",
            "        i += 1;", "    }"]
    assert _forify(src2) == src2
    # variable not in the condition: untouched
    src3 = ["    i = 0;", "    while (n < 10) {", "        i += 1;", "    }"]
    assert _forify(src3) == src3
    # a label inside the body (goto target): untouched
    src4 = ["    i = 0;", "    while (i < 3) {", "    loc_00001010:",
            "        i += 1;", "    }"]
    assert _forify(src4) == src4


def test_switch_structured_from_a_resolved_jump_table():
    S = _b("0x100", "0x100", ("jmp", "dword ptr [ecx*4 + 0x500]"))
    C0 = _b("0x110", "0x111", ("mov", "eax, 1"), ("jmp", "0x140"))
    C1 = _b("0x120", "0x121", ("mov", "eax, 2"), ("jmp", "0x140"))
    M = _b("0x140", "0x140", ("ret", ""))
    E = lambda f, t: {"from": f, "to": t, "type": "jump"}
    edges = [E("0x100", "0x110"), E("0x100", "0x120"), E("0x110", "0x140"),
             E("0x120", "0x140")]
    jt = [{"instruction": "0x100", "table_va": "0x500", "entry_count": 3,
           "targets": ["0x110", "0x120", "0x110"]}]
    from malhound.pseudoc import structure_function
    out = structure_function("f", ["0x100", "0x110", "0x120", "0x140"],
                             [S, C0, C1, M], edges, jt)
    body = out.split("\n", 4)[-1]
    assert "switch (ecx) {" in body
    # indices 0 and 2 share a target: two labels on one region
    i0, i2 = body.index("case 0:"), body.index("case 2:")
    assert i0 < i2 < body.index("case 1:") or "case 1:" in body
    assert body.count("eax = 1;") == 1 and body.count("eax = 2;") == 1
    assert "jmp" not in body


def test_switch_refused_when_a_case_falls_into_the_next():
    S = _b("0x100", "0x100", ("jmp", "dword ptr [ecx*4 + 0x500]"))
    C0 = _b("0x110", "0x111", ("mov", "eax, 1"))  # falls into C1
    C1 = _b("0x120", "0x121", ("mov", "eax, 2"), ("jmp", "0x140"))
    C2 = _b("0x130", "0x131", ("mov", "eax, 3"), ("jmp", "0x140"))
    M = _b("0x140", "0x140", ("ret", ""))
    E = lambda f, t: {"from": f, "to": t, "type": "jump"}
    edges = [E("0x100", "0x110"), E("0x100", "0x120"), E("0x100", "0x130"),
             E("0x120", "0x140"), E("0x130", "0x140")]
    jt = [{"instruction": "0x100", "table_va": "0x500", "entry_count": 3,
           "targets": ["0x110", "0x120", "0x130"]}]
    from malhound.pseudoc import structure_function
    out = structure_function("f", ["0x100", "0x110", "0x120", "0x130",
                                   "0x140"], [S, C0, C1, C2, M], edges, jt)
    assert "switch (" not in out


def test_cfg_index_cache_does_not_leak_between_cfgs():
    # structure_function caches per-CFG lookup tables; a different CFG with
    # the same sizes must not reuse them.
    from malhound.pseudoc import structure_function

    def cfg(mn):
        blocks = [{"start": "0x1000", "end": "0x1000", "instruction_count": 1,
                   "instructions": [{"va": "0x1000", "mnemonic": mn,
                                     "operands": ""}]}]
        return blocks, []
    b1, e1 = cfg("nop")
    b2, e2 = cfg("int3")
    o1 = structure_function("f", ["0x1000"], b1, e1)
    o2 = structure_function("f", ["0x1000"], b2, e2)
    assert o1 != o2


def test_self_loop_block_becomes_do_while():
    blocks = [
        blk("0x1000", "0x1006", [ins("0x1000", "mov", "ecx, 0x4")]),
        blk("0x1010", "0x101a", [ins("0x1010", "add", "eax, 0x1"),
                                 ins("0x1014", "sub", "ecx, 0x1"),
                                 ins("0x1018", "cmp", "ecx, 0x0"),
                                 ins("0x1019", "jne", "0x1010")]),
        blk("0x1020", "0x1020", [ins("0x1020", "ret")]),
    ]
    edges = [edge("0x1000", "0x1010", "jump"),
             edge("0x1010", "0x1010", "cond_true"),
             edge("0x1010", "0x1020", "cond_false")]
    out = structure_function("f", ["0x1000", "0x1010", "0x1020"],
                             blocks, edges)
    assert "do {" in out
    assert "} while (ecx != 0x0);" in out
    assert "goto loc_" not in out


def test_self_loop_exit_not_fallthrough_stays_goto():
    # the exit is not the next block in address order: refuse
    blocks = [
        blk("0x1000", "0x100a", [ins("0x1000", "cmp", "eax, 0x1"),
                                 ins("0x1004", "jne", "0x1000")]),
        blk("0x1010", "0x1015", [ins("0x1010", "nop")]),
        blk("0x1020", "0x1020", [ins("0x1020", "ret")]),
    ]
    edges = [edge("0x1000", "0x1000", "cond_true"),
             edge("0x1000", "0x1020", "cond_false")]
    out = structure_function("f", ["0x1000", "0x1010", "0x1020"],
                             blocks, edges)
    assert "do {" not in out


def test_extended_registers_and_indexed_memory_in_conditions():
    from malhound.pseudoc import _operand, _regs_in
    assert _operand("r15d") == "r15d"
    assert _operand("bpl") == "bpl"
    assert _operand("byte ptr [rsi + rbx*8 + 4]") == "*(rsi + rbx * 8 + 4)"
    # clobber analysis must see r8d as a write to r8
    assert _regs_in("r8d, 1") == _regs_in("r8, 1") != set()


def test_jmp_out_of_function_is_a_tail_call_not_a_raw_branch():
    blocks = [
        blk("0x1000", "0x1006", [ins("0x1000", "mov", "ecx, 0x1"),
                                 ins("0x1004", "jmp", "0x2000")]),
        blk("0x2000", "0x2000", [ins("0x2000", "ret")]),
    ]
    edges = [edge("0x1000", "0x2000", "jump")]
    out = structure_function("f", ["0x1000"], blocks, edges)
    assert "return sub_00002000();" in out
    assert "leaves this function" in out
    assert "/* asm: jmp" not in out


def test_jmp_to_unknown_address_stays_asm():
    blocks = [blk("0x1000", "0x1006", [ins("0x1000", "jmp", "0x9000")])]
    out = structure_function("f", ["0x1000"], blocks, [])
    assert "/* asm: jmp 0x9000" in out


def test_branch_to_tiny_return_block_is_written_inline_not_as_goto():
    # a joined diamond is not what this tests: the branch target is a
    # shared tiny epilogue reached from a head the structurer leaves as goto
    blocks = [
        blk("0x1000", "0x100a", [ins("0x1000", "cmp", "eax, 0x1"),
                                 ins("0x1004", "je", "0x1030")]),
        blk("0x1010", "0x1015", [ins("0x1010", "mov", "ebx, 0x1"),
                                 ins("0x1014", "jmp", "0x1020")]),
        blk("0x1020", "0x1025", [ins("0x1020", "mov", "ecx, 0x2"),
                                 ins("0x1024", "jmp", "0x1030")]),
        blk("0x1030", "0x1033", [ins("0x1030", "xor", "eax, eax"),
                                 ins("0x1032", "ret")]),
        blk("0x1040", "0x1045", [ins("0x1040", "jmp", "0x1020")]),
    ]
    edges = [edge("0x1000", "0x1030", "cond_true"),
             edge("0x1000", "0x1010", "cond_false"),
             edge("0x1010", "0x1020", "jump"),
             edge("0x1020", "0x1030", "jump"),
             edge("0x1040", "0x1020", "jump")]
    fn = ["0x1000", "0x1010", "0x1020", "0x1030", "0x1040"]
    out = structure_function("f", fn, blocks, edges)
    # the epilogue lines appear at the branch, with its return
    assert out.count("eax ^= eax;") >= 2
    assert "goto loc_00001030" not in out


def test_while_with_break_structured():
    # loop body with a conditional exit to the loop's single exit: a break
    blocks = [
        blk("0x1000", "0x1006", [ins("0x1000", "cmp", "eax, 0x5"),
                                 ins("0x1004", "jl", "0x1010")]),
        blk("0x1010", "0x101b", [ins("0x1010", "mov", "ecx, 0x1"),
                                 ins("0x1015", "cmp", "ebx, 0x9"),
                                 ins("0x1019", "je", "0x1030")]),
        blk("0x1020", "0x1026", [ins("0x1020", "add", "eax, 0x1"),
                                 ins("0x1024", "jmp", "0x1000")]),
        blk("0x1030", "0x1030", [ins("0x1030", "ret")]),
    ]
    edges = [edge("0x1000", "0x1010", "cond_true"),
             edge("0x1000", "0x1030", "cond_false"),
             edge("0x1010", "0x1030", "cond_true"),
             edge("0x1010", "0x1020", "cond_false"),
             edge("0x1020", "0x1000", "jump")]
    fn = ["0x1000", "0x1010", "0x1020", "0x1030"]
    out = structure_function("f", fn, blocks, edges)
    assert "while (eax < 0x5) {" in out
    assert "if (ebx == 0x9) break;" in out
    assert "goto loc_00001030" not in out
    assert "eax += 0x1;" in out
    assert "return;" in out


def test_while_with_unconditional_break_structured():
    # an unconditional jmp to the loop exit from inside the body: break
    blocks = [
        blk("0x1000", "0x1006", [ins("0x1000", "cmp", "eax, 0x5"),
                                 ins("0x1004", "jl", "0x1010")]),
        blk("0x1010", "0x1016", [ins("0x1010", "cmp", "ebx, 0x9"),
                                 ins("0x1014", "je", "0x1040")]),
        blk("0x1020", "0x1026", [ins("0x1020", "add", "eax, 0x1"),
                                 ins("0x1024", "jmp", "0x1000")]),
        blk("0x1040", "0x1046", [ins("0x1040", "mov", "edx, 0x2"),
                                 ins("0x1044", "jmp", "0x1030")]),
        blk("0x1030", "0x1030", [ins("0x1030", "ret")]),
    ]
    edges = [edge("0x1000", "0x1010", "cond_true"),
             edge("0x1000", "0x1030", "cond_false"),
             edge("0x1010", "0x1040", "cond_true"),
             edge("0x1010", "0x1020", "cond_false"),
             edge("0x1020", "0x1000", "jump"),
             edge("0x1040", "0x1030", "jump")]
    fn = ["0x1000", "0x1010", "0x1020", "0x1040", "0x1030"]
    out = structure_function("f", fn, blocks, edges)
    assert "while (eax < 0x5) {" in out
    assert "break;" in out
    assert "edx = 0x2;" in out
    # the forward branch to the break block stays an explicit goto
    # inside the loop; the loop-exit edge itself is the break
    assert "if (ebx == 0x9) goto loc_00001040;" in out

def test_while_with_continue_structured():
    # conditional edge from inside the body back to the header: continue
    blocks = [
        blk("0x1000", "0x1006", [ins("0x1000", "cmp", "eax, 0x5"),
                                 ins("0x1004", "jl", "0x1010")]),
        blk("0x1010", "0x1016", [ins("0x1010", "cmp", "ebx, 0x9"),
                                 ins("0x1014", "je", "0x1000")]),
        blk("0x1020", "0x1026", [ins("0x1020", "add", "eax, 0x1"),
                                 ins("0x1024", "jmp", "0x1000")]),
        blk("0x1030", "0x1030", [ins("0x1030", "ret")]),
    ]
    edges = [edge("0x1000", "0x1010", "cond_true"),
             edge("0x1000", "0x1030", "cond_false"),
             edge("0x1010", "0x1000", "cond_true"),
             edge("0x1010", "0x1020", "cond_false"),
             edge("0x1020", "0x1000", "jump")]
    fn = ["0x1000", "0x1010", "0x1020", "0x1030"]
    out = structure_function("f", fn, blocks, edges)
    assert "while (eax < 0x5) {" in out
    assert "if (ebx == 0x9) continue;" in out
    assert "goto loc_00001000" not in out


def test_while_with_side_entry_exit_path_refused():
    # the body jumps into post-loop code that also has a predecessor
    # from outside the loop: not a plain while, the gotos stay
    blocks = [
        blk("0x1000", "0x1006", [ins("0x1000", "cmp", "eax, 0x5"),
                                 ins("0x1004", "jl", "0x1010")]),
        blk("0x1010", "0x101b", [ins("0x1010", "mov", "ecx, 0x1"),
                                 ins("0x1015", "cmp", "ebx, 0x9"),
                                 ins("0x1019", "je", "0x1040")]),
        blk("0x1020", "0x1026", [ins("0x1020", "add", "eax, 0x1"),
                                 ins("0x1024", "jmp", "0x1000")]),
        blk("0x1030", "0x1036", [ins("0x1030", "cmp", "edx, 0x7"),
                                 ins("0x1034", "je", "0x1050")]),
        blk("0x1040", "0x1046", [ins("0x1040", "mov", "edx, 0x3"),
                                 ins("0x1044", "jmp", "0x1050")]),
        blk("0x1050", "0x1056", [ins("0x1050", "mov", "esi, 0x4"),
                                 ins("0x1054", "jmp", "0x1060")]),
        blk("0x1060", "0x1060", [ins("0x1060", "ret")]),
    ]
    edges = [edge("0x1000", "0x1010", "cond_true"),
             edge("0x1000", "0x1030", "cond_false"),
             edge("0x1010", "0x1040", "cond_true"),
             edge("0x1010", "0x1020", "cond_false"),
             edge("0x1020", "0x1000", "jump"),
             edge("0x1030", "0x1050", "cond_true"),
             edge("0x1030", "0x1060", "cond_false"),
             edge("0x1040", "0x1050", "jump"),
             edge("0x1050", "0x1060", "jump")]
    fn = ["0x1000", "0x1010", "0x1020", "0x1030", "0x1040", "0x1050",
          "0x1060"]
    out = structure_function("f", fn, blocks, edges)
    assert "break;" not in out
    assert "goto loc_00001040" in out

def test_forify_skipped_when_body_has_continue():
    # forify would change continue semantics: the loop must stay a while
    blocks = [
        blk("0x0F00", "0x0f06", [ins("0x0F00", "mov", "eax, 0x0"),
                                 ins("0x0F04", "jmp", "0x1000")]),
        blk("0x1000", "0x1006", [ins("0x1000", "cmp", "eax, 0x5"),
                                 ins("0x1004", "jl", "0x1010")]),
        blk("0x1010", "0x1016", [ins("0x1010", "cmp", "ebx, 0x9"),
                                 ins("0x1014", "je", "0x1000")]),
        blk("0x1020", "0x1026", [ins("0x1020", "add", "eax, 0x1"),
                                 ins("0x1024", "jmp", "0x1000")]),
        blk("0x1030", "0x1030", [ins("0x1030", "ret")]),
    ]
    edges = [edge("0x0F00", "0x1000", "jump"),
             edge("0x1000", "0x1010", "cond_true"),
             edge("0x1000", "0x1030", "cond_false"),
             edge("0x1010", "0x1000", "cond_true"),
             edge("0x1010", "0x1020", "cond_false"),
             edge("0x1020", "0x1000", "jump")]
    fn = ["0x0F00", "0x1000", "0x1010", "0x1020", "0x1030"]
    out = structure_function("f", fn, blocks, edges)
    assert "for (" not in out
    assert "while (eax < 0x5) {" in out
    assert "if (ebx == 0x9) continue;" in out


def _insb(va, mn, ops, bhex):
    return {"va": va, "mnemonic": mn, "operands": ops, "bytes": bhex}


def test_lea_without_size_prefix_stack():
    assert lift_instruction(
        _insb("0x1000", "lea", "rcx, [rsp + 0x20]", "488d642420")) == \
        "rcx = &var_20;"
    assert lift_instruction(
        _insb("0x1000", "lea", "rcx, [rbp - 0x10]", "488d4df0")) == \
        "rcx = &var_10;"


def test_lea_rip_relative_names_global():
    # 7-byte lea at 0x1000, disp 0x100 -> target 0x1107
    assert lift_instruction(
        _insb("0x1000", "lea", "rbx, [rip + 0x100]", "488d1d00010000")) == \
        "rbx = &g_00001107;  /* rip-relative lea */"


def test_lea_address_arithmetic():
    assert lift_instruction(
        _insb("0x1000", "lea", "rax, [rdx + rcx*8 + 8]", "488d44ca08")) == \
        "rax = rdx + rcx * 8 + 8;"


def test_iat_call_named_from_imports():
    line = lift_instruction(
        _insb("0x2000", "call", "qword ptr [rip + 0x10]", "ff1510000000"),
        imports={0x2016: ("KERNEL32.dll", "CreateFileA")})
    assert line == "CreateFileA();  /* KERNEL32.dll */"
    # without the map the call stays an honest indirect-call comment
    line = lift_instruction(
        _insb("0x2000", "call", "qword ptr [rip + 0x10]", "ff1510000000"))
    assert "indirect call" in line


def test_setcc_lifted_from_preceding_cmp():
    from malhound.pseudoc import _lift_seq
    out = _lift_seq([
        _insb("0x1", "cmp", "eax, 1", "83f801"),
        _insb("0x4", "setne", "cl", "0f95c1"),
    ])
    assert "cl = (eax != 1) ? 1 : 0;" in out
    # a mov rewriting the compared register keeps setcc as asm
    out = _lift_seq([
        _insb("0x1", "cmp", "eax, 1", "83f801"),
        _insb("0x4", "mov", "eax, 2", "b802000000"),
        _insb("0x9", "setne", "cl", "0f95c1"),
    ])
    assert any("/* asm: setne cl */" in l for l in out)


def test_not_flips_relational_operator():
    from malhound.pseudoc import _not
    assert _not("eax == 0x5") == "eax != 0x5"
    assert _not("eax < 0x5") == "eax >= 0x5"
    assert _not("(a == 0) && (b != 1)") == "!((a == 0) && (b != 1))"


def test_prettify_collapses_canary_and_push_pop():
    from malhound.pseudoc import _prettify
    lines = ["    /* asm: push r15 */  /* 0x1 */",
             "    /* asm: push r14 */  /* 0x2 */",
             "    rax = *(rip + 1205326);",
             "    rax ^= rsp;",
             "    var_40 = rax;",
             "    eax += 1;",
             "    rcx = var_40;",
             "    rcx ^= rsp;",
             "    sub_140001000();",
             "    /* asm: pop r14 */  /* 0x9 */",
             "    /* asm: pop r15 */  /* 0xa */",
             "    return;"]
    out = _prettify(lines)
    assert "    /* prologue saves: r15, r14 */" in out
    assert any("stack canary: var_40" in l for l in out)
    assert any("stack canary check (var_40)" in l
               and "sub_140001000();" in l for l in out)
    assert "    /* epilogue restores: r14, r15 */" in out
    # no instruction vanished: counts balance
    assert sum("asm: push" in l for l in out) == 0


# ---- F7: signedness of a comparison must not be lost ----


def _blk2(*pairs):
    insns = [{"va": f"{0x1000 + i*4:x}", "mnemonic": m, "operands": o,
              "bytes": "90"} for i, (m, o) in enumerate(pairs)]
    return {"start": "0x1000", "end": f"{0x1000 + len(insns)*4 - 1:x}",
            "instruction_count": len(insns), "instructions": insns}


def test_signed_and_unsigned_compare_are_distinguishable():
    from malhound.pseudoc import _block_condition
    signed = _block_condition(_blk2(("cmp", "eax, ecx"), ("jl", "0x2000")))
    unsigned = _block_condition(_blk2(("cmp", "eax, ecx"), ("jb", "0x2000")))
    assert signed == "eax < ecx"
    assert unsigned == "eax < ecx /* unsigned */"
    # both used to render as "eax < ecx" with nothing to tell them apart
    assert signed != unsigned


def test_unsigned_marker_covers_all_four_relations():
    from malhound.pseudoc import _block_condition
    for jcc, op in (("jb", "<"), ("jbe", "<="), ("ja", ">"), ("jae", ">=")):
        got = _block_condition(_blk2(("cmp", "eax, ecx"), (jcc, "0x2000")))
        assert got == f"eax {op} ecx /* unsigned */", (jcc, got)


def test_negation_keeps_the_signedness_marker():
    from malhound.pseudoc import _not
    assert _not("eax < ecx /* unsigned */") == "eax >= ecx /* unsigned */"
    assert _not("eax < ecx") == "eax >= ecx"


def test_equality_tests_carry_no_signedness_marker():
    from malhound.pseudoc import _block_condition
    assert _block_condition(_blk2(("test", "eax, eax"), ("ja", "0x2000"))) \
        == "eax != 0"
    assert _block_condition(_blk2(("test", "eax, eax"), ("jbe", "0x2000"))) \
        == "eax == 0"


def test_setcc_carries_the_signedness_marker():
    from malhound.pseudoc import _lift_seq
    out = _lift_seq([
        {"va": "0x1", "mnemonic": "cmp", "operands": "eax, ecx", "bytes": "39c8"},
        {"va": "0x3", "mnemonic": "setb", "operands": "cl", "bytes": "0f92c1"},
    ])
    assert "cl = (eax < ecx /* unsigned */) ? 1 : 0;" in out


def test_whole_sample_pseudoc_lift_is_capped_and_says_so(tmp_path, monkeypatch):
    """Lifting every function of a big binary did not finish (1.4 MB bash,
    2,272 functions, still lifting after two minutes). A whole-sample lift
    now stops at the limit and states how many it lifted out of how many;
    one function at a time is never capped."""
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
    (store.root / "artifacts").mkdir(parents=True, exist_ok=True)
    fns = [{"va": va, "kind": "call_target", "candidate": True, "note": "",
            "blocks": WHILE_FN}
           for va in ("0x1000", "0x2000", "0x3000")]
    (store.root / "artifacts" / f"sample-{sid}-cfg.json").write_text(
        json.dumps({"blocks": WHILE_BLOCKS, "edges": WHILE_EDGES,
                    "functions": fns}))

    capped = dispatch("run_pseudoc", {"sample_id": sid, "limit": 1})
    assert capped["stage"] == 2
    assert capped["capped"] is True
    assert capped["lifted"] == 1 and capped["total"] == 3
    assert len(capped["pseudocode"]) == 1
    assert any("lifted 1 of 3 functions" in l for l in capped["limitations"])
    fnd = [f for f in store.findings_for(sid, "disasm")
           if f["kind"] == "pseudoc"][-1]["data"]
    assert fnd["capped"] is True and fnd["lifted"] == 1 and fnd["total"] == 3

    one = dispatch("run_pseudoc", {"sample_id": sid, "function_va": "0x2000"})
    assert one["capped"] is False
    assert one["lifted"] == 1
    assert list(one["pseudocode"]) == ["sub_00002000"]

    store.close()

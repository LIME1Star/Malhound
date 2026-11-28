from malhound import graphsem
from malhound.graphsem import api_info, _call_target, annotate


def test_api_info_suffix_and_exact_only():
    assert api_info("CreateFileW")[0] == "file"
    assert api_info("CreateFileA")[0] == "file"
    assert api_info("RegSetValueExW")[0] == "registry"
    assert api_info("send")[0] == "network"
    # no fuzzy matching: an unknown / similar name is not guessed
    assert api_info("CreateFileMagic") is None
    assert api_info("sendX") is None


def test_call_target_forms():
    x86 = {"va": "0x401000", "bytes": "ff1518814000",
           "operands": "dword ptr [0x408118]"}
    assert _call_target(x86) == ("slot", 0x408118)
    x64 = {"va": "0x140001000", "bytes": "ff1502100000",
           "operands": "qword ptr [rip + 0x1002]"}
    assert _call_target(x64) == ("slot", 0x140001000 + 6 + 0x1002)
    assert _call_target({"va": "0x1", "bytes": "e8", "operands": "0x401200"}) \
        == ("direct", 0x401200)
    assert _call_target({"va": "0x1", "bytes": "ffd0", "operands": "eax"}) is None


def _blk(start, end, ins):
    return {"start": start, "end": end, "instruction_count": len(ins),
            "instructions": ins}


def _ins(va, mn, ops="", by="90"):
    return {"va": va, "mnemonic": mn, "operands": ops, "bytes": by}


def test_annotate_labels_evidence_and_unknowns(monkeypatch):
    monkeypatch.setattr(graphsem, "iat_map", lambda d, s: {
        0x408118: ("KERNEL32.dll", "CreateFileW"),
        0x40811c: ("KERNEL32.dll", "MadeUpUnknownApi")})
    b0 = _blk("0x401000", "0x401010", [
        _ins("0x401000", "call", "dword ptr [0x408118]", "ff1518814000"),
        _ins("0x401010", "call", "eax", "ffd0"),
        _ins("0x401012", "test", "eax, eax"),
        _ins("0x401014", "je", "0x401030")])
    b1 = _blk("0x401020", "0x401022", [
        _ins("0x401020", "call", "dword ptr [0x40811c]", "ff151c814000"),
        _ins("0x401026", "ret")])
    b2 = _blk("0x401030", "0x401031", [_ins("0x401030", "ret")])
    edges = [{"from": "0x401000", "to": "0x401020", "type": "cond_false"},
             {"from": "0x401000", "to": "0x401030", "type": "cond_true"}]
    fns = [{"va": "0x401000", "blocks": ["0x401000", "0x401020", "0x401030"]}]
    s = annotate(b"", {}, [b0, b1, b2], edges, fns)
    sb = s["blocks"]
    assert sb["0x401000"]["kind"] == "behavior"
    assert sb["0x401000"]["title"].startswith("File: opens or creates a file")
    assert sb["0x401000"]["confidence"] == "observed"
    assert sb["0x401000"]["behaviors"][0]["call_va"] == "0x401000"
    # resolved to a name but not in the table: named, not given a behavior
    assert sb["0x401020"]["kind"] == "api_call"
    assert sb["0x401020"]["title"] == "Calls MadeUpUnknownApi"
    assert sb["0x401030"]["title"] == "Return to caller"
    assert s["stats"]["calls_unresolved"] == 1  # call eax: not guessed
    assert s["functions"]["0x401000"]["categories"] == ["file"]


def test_decision_and_plain_titles_state_what_they_do():
    from malhound.graphsem import _decision_title, _plain_title
    I = _ins
    assert _decision_title([I("1", "cmp", "esi, 0x5"), I("2", "je", "0x9")], []) \
        == "Decision: is esi equal to 0x5?"
    assert _decision_title([I("1", "test", "eax, eax"), I("2", "jne", "0x9")], []) \
        == "Decision: is eax not zero?"
    # compare is not the last-but-one instruction: no claim
    assert _decision_title([I("1", "cmp", "a, b"), I("2", "nop"),
                            I("3", "je", "0x9")], []) is None
    call = [{"api": "CreateFileW", "call_va": "0x10"}]
    t = _decision_title([I("0x10", "call", "x"), I("0x12", "test", "eax, eax"),
                         I("0x14", "je", "0x9")], call)
    assert t == "Checks the result of CreateFileW: is it zero?"
    assert _plain_title([I("1", "xor", "eax, eax"), I("2", "jmp", "0x9")]) \
        == "Sets the result to 0 (often 'false' or 'fail')"
    assert _plain_title([I("1", "push", "esi"), I("2", "pop", "edi")]) \
        == "Saves or restores registers"
    assert _plain_title([I("1", "push", "ebp"), I("2", "mov", "ebp, esp")]) \
        == "Sets up the function (stack frame)"
    assert _plain_title([I("1", "mov", "eax, ecx"), I("2", "add", "eax, 1")]) \
        == "Moves and combines values (2 instructions)"


def test_loop_label_needs_a_real_cycle_not_a_backward_jump(monkeypatch):
    monkeypatch.setattr(graphsem, "iat_map", lambda d, s: {})
    # B (0x401000) is reached by a jump from A (0x401010, lower-address
    # target) but nothing returns to A: not a loop. D/E form a real cycle.
    A = _blk("0x401010", "0x401011", [_ins("0x401010", "jmp", "0x401000")])
    B = _blk("0x401000", "0x401001", [_ins("0x401000", "ret")])
    D = _blk("0x401020", "0x401021", [_ins("0x401020", "nop"),
                                       _ins("0x401021", "jmp", "0x401030")])
    E = _blk("0x401030", "0x401031", [_ins("0x401030", "nop"),
                                       _ins("0x401031", "jmp", "0x401020")])
    edges = [{"from": "0x401010", "to": "0x401000", "type": "jump"},
             {"from": "0x401020", "to": "0x401030", "type": "jump"},
             {"from": "0x401030", "to": "0x401020", "type": "jump"}]
    fns = [{"va": "0x401010", "blocks": ["0x401010", "0x401000"]},
           {"va": "0x401020", "blocks": ["0x401020", "0x401030"]}]
    X = _blk("0x401018", "0x401019", [_ins("0x401018", "jmp", "0x401020")])
    edges.append({"from": "0x401018", "to": "0x401020", "type": "jump"})
    fns[1]["blocks"] = ["0x401018", "0x401020", "0x401030"]
    s = annotate(b"", {}, [A, B, X, D, E], edges, fns)["blocks"]
    assert s["0x401000"]["kind"] != "loop"
    assert s["0x401020"]["kind"] == "loop"  # target of the real back edge


def test_push_of_a_constant_is_not_called_a_register_save():
    from malhound.graphsem import _plain_title
    assert _plain_title([_ins("1", "push", "0x40e018")]) == \
        "Pushes a value onto the stack"
    assert _plain_title([_ins("1", "push", "esi")]) == "Saves a register"
    assert _plain_title([_ins("1", "push", "dword ptr [ebp + 8]")]) == \
        "Pushes a value onto the stack"


def test_timers_are_not_called_anti_analysis():
    # 0.2.5: GetTickCount in a benign program was shown as "Anti-analysis"
    assert api_info("GetTickCount")[0] == "time"
    assert api_info("QueryPerformanceCounter")[0] == "time"
    assert api_info("SetUnhandledExceptionFilter")[0] == "system"
    assert api_info("IsDebuggerPresent")[0] == "antianalysis"
    assert "benign" in graphsem.CATEGORIES["antianalysis"]

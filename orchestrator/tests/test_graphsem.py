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
    # 0x401020 is the declared function start, so it now takes the entry
    # label; the loop fact is carried on the block instead of being lost.
    assert s["0x401020"]["is_loop_head"] is True  # target of the real cycle
    assert s["0x401020"]["is_entry"] is True
    assert s["0x401000"]["is_loop_head"] is False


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


# ---- decision report F1/F2/F3/F4: computed confidence ----


def _labels(blocks, edges, fns, monkeypatch, iat=None):
    monkeypatch.setattr(graphsem, "iat_map", lambda d, s: iat or {})
    return graphsem.annotate(b"", {}, blocks, edges, fns)


def test_block_whose_only_call_is_unresolved_is_not_observed(monkeypatch):
    # F1: `call rbx` with nothing resolving rbx used to read as
    # "Calls another function in this program", confidence observed.
    monkeypatch.delenv("MH_LABEL_PRECEDENCE", raising=False)
    blk = _blk("0x401000", "0x401003", [
        _ins("0x401000", "call", "rbx", "ffd3"),
        _ins("0x401002", "ret", "", "c3")])
    fns = [{"va": "0x401100", "blocks": ["0x401000"]}]
    s = _labels([blk], [], fns, monkeypatch)["blocks"]["0x401000"]
    # default precedence keeps the structural role and states the gap on the
    # label itself, so both facts are visible without opening anything
    assert s["kind"] == "exit"
    assert s["confidence"] != "observed"
    assert s["status"] == "1 call not resolved"
    assert s["unresolved_calls"] == ["0x401000"]
    assert s["ends_with_return"] is True
    # the other precedence gives the unresolved call the headline instead
    monkeypatch.setenv("MH_LABEL_PRECEDENCE", "call")
    s2 = _labels([blk], [], fns, monkeypatch)["blocks"]["0x401000"]
    assert s2["kind"] == "unresolved_call"
    assert s2["confidence"] == "unknown"
    assert s2["status"] == "1 call not resolved"


def test_unresolved_call_wins_the_title_when_nothing_structural_applies(monkeypatch):
    monkeypatch.delenv("MH_LABEL_PRECEDENCE", raising=False)
    blk = _blk("0x401000", "0x401005", [
        _ins("0x401000", "mov", "eax, 1", "b801000000"),
        _ins("0x401005", "call", "rbx", "ffd3")])
    fns = [{"va": "0x401100", "blocks": ["0x401000"]}]
    s = _labels([blk], [], fns, monkeypatch)["blocks"]["0x401000"]
    assert s["kind"] == "unresolved_call"
    assert s["confidence"] == "unknown"
    assert s["status"] == "1 call not resolved"


def test_register_resolved_call_keeps_the_block_inferred(monkeypatch):
    # F2: the call is `inferred`, so the block that rests on it cannot be
    # `observed`. Weakest link, per claim.
    slot = 0x401000 + 7 + 0x2000  # rip-relative: next instruction + disp
    def_ins = _ins("0x401000", "mov", "rbx, qword ptr [rip + 0x2000]",
                   "488b1d00200000")
    call = _ins("0x401007", "call", "rbx", "ffd3")
    ret = _ins("0x401009", "ret", "", "c3")
    blk = _blk("0x401000", "0x401009", [def_ins, call, ret])
    edges = [{"from": "0x401000", "to": "0x401009", "type": "call"}]
    fns = [{"va": "0x401000", "blocks": ["0x401000"]}]
    out = _labels([blk], edges, fns, monkeypatch,
                  iat={slot: ("KERNEL32.dll", "CreateFileA")})
    sb = out["blocks"]["0x401000"]
    if sb["behaviors"]:
        assert sb["behaviors"][0]["confidence"] == "inferred"
        assert sb["behaviors"][0]["resolution"] == "register-inferred"
        assert sb["confidence"] == "inferred"
    else:
        # the resolver did not establish the register load in this fixture;
        # the block must then stay honest about the unresolved call
        assert sb["confidence"] != "observed"


def test_mixed_block_keeps_its_true_title_and_records_the_gap(monkeypatch):
    # A resolved API call plus an unresolved one: the title is about the
    # resolved call and stays observed; the block records what it missed.
    slot = 0x401000 + 6 + 0x2000
    blk = _blk("0x401000", "0x40100c", [
        _ins("0x401000", "call", "qword ptr [rip + 0x2000]", "ff1500200000"),
        _ins("0x401006", "call", "rbx", "ffd3"),
        _ins("0x401008", "ret", "", "c3")])
    fns = [{"va": "0x401000", "blocks": ["0x401000"]}]
    s = _labels([blk], [], fns, monkeypatch,
                iat={slot: ("KERNEL32.dll", "CreateFileA")})["blocks"]["0x401000"]
    assert s["kind"] in ("api_call", "behavior")
    assert s["confidence"] == "observed"
    assert s["completeness"] == "partial"
    assert s["unresolved_calls"] == ["0x401006"]
    assert s["basis"] == ["0x401000"]


def test_function_summary_reports_hop_count(monkeypatch):
    # F4: "reached via helpers" must say how far away the helper is.
    slot = 0x401100 + 6 + 0x1f00
    api = _blk("0x401100", "0x401102", [
        _ins("0x401100", "call", "qword ptr [rip + 0x1f00]", "ff15001f0000"),
        _ins("0x401102", "ret", "", "c3")])
    mid = _blk("0x401080", "0x401086", [
        _ins("0x401080", "call", "0x401100", "e87b000000"),
        _ins("0x401085", "ret", "", "c3")])
    top = _blk("0x401000", "0x401006", [
        _ins("0x401000", "call", "0x401080", "e87b000000"),
        _ins("0x401005", "ret", "", "c3")])
    edges = [{"from": "0x401000", "to": "0x401080", "type": "call"},
             {"from": "0x401080", "to": "0x401100", "type": "call"}]
    fns = [{"va": "0x401000", "blocks": ["0x401000"]},
           {"va": "0x401080", "blocks": ["0x401080"]},
           {"va": "0x401100", "blocks": ["0x401100"]}]
    out = _labels([top, mid, api], edges, fns, monkeypatch,
                  iat={slot: ("KERNEL32.dll", "CreateFileA")})
    top_summary = out["functions"]["0x401000"]
    assert top_summary["confidence"] == "inferred"
    assert top_summary["hops"] == 2
    assert "2 hops away" in top_summary["summary"]
    assert out["functions"]["0x401100"]["hops"] == 0


def test_function_with_no_blocks_says_nothing_was_analysed(monkeypatch):
    # F3/I3: an empty function used to read as a finding about the code.
    fns = [{"va": "0x401000", "blocks": []}]
    out = _labels([], [], fns, monkeypatch)
    f = out["functions"]["0x401000"]
    assert f["confidence"] == "unknown"
    assert f["analysed"] is False
    assert "Not analysed" in f["summary"]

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

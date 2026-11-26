"""Encoded-string recovery tests."""
from malhound.strdec import stack_strings, xor_single_byte


def test_xor_single_byte_recovers_url():
    plain = b"\x00\x00" + b"https://c2.badexample.com/gate" + b"\x00" * 8
    key = 0x41
    data = bytes(b ^ key for b in plain) + b"\xff" * 32
    findings = xor_single_byte(data)
    assert findings, "no XOR findings"
    f41 = [f for f in findings if f["key"] == "0x41"]
    assert f41
    values = [s["value"] for s in f41[0]["strings"]]
    assert any("https://c2.badexample.com/gate" in v for v in values)
    assert "not show runtime use" in f41[0]["note"]


def test_xor_no_false_hits_on_plain():
    data = b"This program cannot be run in DOS mode.\x00" + b"\x00" * 64
    findings = xor_single_byte(data)
    # plain text is not XOR-encoded; only the markerless scan should find none
    keys = {f["key"] for f in findings}
    assert len(keys) == 0 or all(
        not any("This program" in s["value"] for s in f["strings"])
        for f in findings)


def test_stack_string_reconstruction():
    # mov byte ptr [rbp - 0x40 + i], ch  for "cmd.exe"
    insns = []
    text = "cmd.exe"
    va = 0x401000
    for i, ch in enumerate(text.encode()):
        insns.append({
            "va": f"0x{va + i * 7:x}",
            "mnemonic": "mov",
            "operands": f"byte ptr [rbp - 0x{0x40 - i:x}], 0x{ch:x}",
        })
    out = stack_strings(insns)
    assert len(out) == 1
    assert out[0]["value"] == "cmd.exe"
    assert out[0]["method"] == "stack_string"


def test_stack_string_ignores_non_printable():
    insns = [{
        "va": f"0x{0x401000 + i * 7:x}",
        "mnemonic": "mov",
        "operands": f"byte ptr [rbp - 0x{0x40 - i:x}], 0x{b:02x}",
    } for i, b in enumerate([0x01, 0x02, 0x03, 0x04, 0x05])]
    assert stack_strings(insns) == []


def test_stack_string_too_short_rejected():
    insns = [{
        "va": f"0x{0x401000 + i * 7:x}",
        "mnemonic": "mov",
        "operands": f"byte ptr [rbp - 0x{0x40 - i:x}], 0x{ch:x}",
    } for i, ch in enumerate(b"abc")]
    assert stack_strings(insns) == []

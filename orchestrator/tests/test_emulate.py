"""Micro-emulation tests: decode stub recovery."""
import struct

from malhound.emulate import emulate_range, find_decode_stub_candidates
from tests.test_disasm_correlation import make_pe_with_code


def _xor_decode_stub(key: int, payload: bytes):
    """32-bit stub at .text:
        mov esi, payload_rva+base   ; 0xBE imm32
        mov ecx, len                ; 0xB9 imm32
    loop:
        xor byte [esi], key         ; 0x80 0x36 imm8
        inc esi                     ; 0x46
        loop back                   ; 0xE2 rel8
        ret                         ; 0xC3
    Payload is appended in .text after the stub at a fixed offset.
    """
    base = 0x400000
    text_va = base + 0x1000
    stub_len = 5 + 5 + 3 + 1 + 2 + 1
    payload_off = 0x80
    payload_va = text_va + payload_off
    code = bytearray(0x200)
    code[0x00] = 0xBE
    struct.pack_into("<I", code, 0x01, payload_va)
    code[0x05] = 0xB9
    struct.pack_into("<I", code, 0x06, len(payload))
    code[0x0A:0x0D] = b"\x80\x36" + bytes([key])   # xor byte [esi], key
    code[0x0D] = 0x46                               # inc esi
    code[0x0E] = 0xE2
    code[0x0F] = 0xFA                               # loop -6 -> 0x0A
    code[0x10] = 0xC3                               # ret
    enc = bytes(b ^ key for b in payload)
    code[payload_off:payload_off + len(enc)] = enc
    return bytes(code)


def test_emulation_recovers_xor_decoded_string(tmp_path):
    payload = b"https://c2.hidden.example/beacon\x00"
    code = _xor_decode_stub(0x23, payload)
    pe = make_pe_with_code(tmp_path / "stub.exe", code, [])
    out = emulate_range(pe.read_bytes(), 0x1000)
    assert out["ran"] is True
    assert out["stop_reason"] == "reached ret (end of stub)"
    assert out["instructions_executed"] > 0
    values = [r["value"] for r in out["recovered"]]
    assert any("https://c2.hidden.example/beacon" in v for v in values), values
    rec = [r for r in out["recovered"] if "beacon" in r["value"]][0]
    assert rec["method"] == "micro_emulation"


def test_decode_stub_candidate_found(tmp_path):
    payload = b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    code = _xor_decode_stub(0x11, payload)
    pe = make_pe_with_code(tmp_path / "cand.exe", code, [])
    cands = find_decode_stub_candidates(pe.read_bytes())
    assert cands
    assert any(c["loop_start_rva"] == "0x100a" for c in cands)


def test_emulation_refuses_non_pe():
    out = emulate_range(b"not a pe", 0x1000)
    assert out["ran"] is False
    assert out["stop_reason"]


def test_emulation_caps_runaway(tmp_path):
    # infinite loop: jmp $ ; must stop at the instruction cap
    code = bytearray(0x100)
    code[0:2] = b"\xEB\xFE"
    pe = make_pe_with_code(tmp_path / "loop.exe", bytes(code), [])
    out = emulate_range(pe.read_bytes(), 0x1000, max_instructions=5000,
                        timeout_s=3.0)
    assert out["ran"] is True
    assert out["instructions_executed"] <= 5000 + 1
    assert "cap" in out["stop_reason"] or "exhausted" in out["stop_reason"]


def test_find_stubs_scales_on_large_code(tmp_path):
    # Regression: the candidate finder used to rescan the whole instruction
    # list per backward jump (O(n^2)); on a large section it must stay fast.
    import time
    buf = bytearray()
    for i in range(40000):
        buf += b"\x48\x83\xf8\x00"          # cmp rax, 0
        buf += b"\x0f\x85\xf0\xff\xff\xff"  # jnz -16 (backward)
    code = bytes(buf)
    pe = make_pe_with_code(tmp_path / "big.exe", code, [])
    t0 = time.time()
    find_decode_stub_candidates(pe.read_bytes())
    assert time.time() - t0 < 10


def test_overlapping_sections_do_not_crash_emulation(tmp_path):
    """MH-006: page-rounded section spans that overlap raised UC_ERR_MAP
    at map time and killed the whole emulation."""
    pe = make_pe_with_code(tmp_path / "ov.exe", _xor_decode_stub(0x5A, b"http://overlap.test/x"), [])
    b = bytearray(pe.read_bytes())
    s = 0x98 + 224
    # Second section starts inside the first section's page.
    struct.pack_into("<I", b, s + 40 + 12, 0x1100)
    out = emulate_range(bytes(b), 0x1000)
    assert out["ran"] is True
    assert any("overlap" in x for x in out["limitations"]), out["limitations"]

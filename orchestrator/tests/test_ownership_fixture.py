"""Ownership against a PE whose function boundaries are declared, not inferred.

There is no PE cross-compiler in this environment: `objcopy -O pei-x86-64`
turns an ELF into a PE that has no entry point and per-section sizes of 0x200,
so MALHOUND decodes 2 blocks of it and nothing can be concluded. Instead this
fixture is hand-assembled x86 in a hand-built PE, which gives something the
corpus cannot: boundaries that are known by construction. The two hard cases
are laid out on purpose.

    image base 0x400000, .text at RVA 0x1000

    0x401000  A entry:  push ebp; mov ebp, esp; call 0x401030
    0x401008            cmp dword [ebp+8], 0
    0x40100C            je  0x401012
    0x40100E            jmp 0x401040      <- into B's address range
    0x401012            jmp 0x401050      <- the shared tail
    0x401030  B entry:  jmp 0x401050
    0x401040            pop eax; ret      <- reached only from A, but sits
                                             above B's start: the nearest-start
                                             rule gives it to B, wrongly
    0x401050            xor eax, eax; ret <- reached from both A and B:
                                             genuinely ambiguous

Nothing is executed: the bytes are only disassembled.
"""
from __future__ import annotations

import struct
from pathlib import Path

from malhound.rdisasm import recursive_disassemble

BASE = 0x400000
TEXT_RVA = 0x1000


def _pe32_with_text(text: bytes, entry_rva: int = TEXT_RVA) -> bytes:
    """A minimal PE32 whose .text holds `text` at RVA 0x1000."""
    size = max(0x200, (len(text) + 0x1FF) // 0x200 * 0x200)
    b = bytearray(0x400 + size)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", b, 0x84, 0x014C)          # i386
    struct.pack_into("<H", b, 0x86, 1)               # one section
    struct.pack_into("<H", b, 0x94, 224)             # optional header size
    struct.pack_into("<H", b, 0x96, 0x0102)          # executable image
    o = 0x98
    struct.pack_into("<H", b, o, 0x10B)              # PE32 magic
    struct.pack_into("<I", b, o + 16, entry_rva)     # entry point
    struct.pack_into("<I", b, o + 28, BASE)          # image base
    struct.pack_into("<I", b, o + 32, 0x1000)        # section alignment
    struct.pack_into("<I", b, o + 36, 0x200)         # file alignment
    struct.pack_into("<I", b, o + 56, 0x2000)        # size of image
    struct.pack_into("<I", b, o + 60, 0x400)         # size of headers
    struct.pack_into("<H", b, o + 68, 3)             # subsystem: console
    struct.pack_into("<I", b, o + 92, 16)            # number of directories
    s = o + 224
    b[s:s + 5] = b".text"
    struct.pack_into("<IIII", b, s + 8, size, TEXT_RVA, size, 0x400)
    struct.pack_into("<I", b, s + 36, 0x60000020)    # code | execute | read
    b[0x400:0x400 + len(text)] = text
    return bytes(b)


# A: push ebp / mov ebp,esp / call 0x401030 / cmp [ebp+8],0 / je 0x401012 /
#    jmp 0x401040 ; pad ; 0x401012: jmp 0x401050
_TEXT = b"".join([
    bytes.fromhex("55"),          # 0x401000 push ebp
    bytes.fromhex("89e5"),        # 0x401001 mov ebp, esp
    bytes.fromhex("e828000000"),  # 0x401003 call 0x401030
    bytes.fromhex("837d0800"),    # 0x401008 cmp dword [ebp+8], 0
    bytes.fromhex("7404"),        # 0x40100C je 0x401012
    bytes.fromhex("eb30"),        # 0x40100E jmp 0x401040
    bytes.fromhex("cccc"),        # 0x401010 padding
    bytes.fromhex("eb3c"),        # 0x401012 jmp 0x401050
    b"\xcc" * 0x1C,              # 0x401014..0x40102F padding
    bytes.fromhex("eb1e"),        # 0x401030 jmp 0x401050   (B entry)
    b"\xcc" * 0x0E,              # 0x401032..0x40103F padding
    bytes.fromhex("58c3"),        # 0x401040 pop eax; ret   (A's out-of-line)
    b"\xcc" * 0x0E,              # 0x401042..0x40104F padding
    bytes.fromhex("31c0c3"),      # 0x401050 xor eax,eax; ret (shared tail)
])


def _cfg(tmp_path: Path):
    p = tmp_path / "ownership-fixture.exe"
    p.write_bytes(_pe32_with_text(_TEXT))
    return recursive_disassemble(p.read_bytes())


def test_out_of_line_block_belongs_to_the_function_that_reaches_it(tmp_path):
    out = _cfg(tmp_path)
    owner = {}
    for fn in out["functions"]:
        for b in fn["blocks"]:
            owner[b] = fn["va"]
    # 0x401040 sits above B's start (0x401030) but only A reaches it.
    # The nearest-start rule would say 0x401030; the source says A.
    assert owner.get("0x401040") == "0x401000", owner
    assert out["ownership"]["reassigned"] >= 1


def test_shared_tail_is_recorded_as_ambiguous_not_silently_picked(tmp_path):
    out = _cfg(tmp_path)
    # 0x401050 is reached from both entries: the conflict is counted and
    # named in the limitations, not hidden behind an arbitrary owner.
    assert out["ownership"]["conflicts"] >= 1
    assert any("two entries" in l for l in out["limitations"])


def test_every_block_is_reachable_from_its_owner_entry(tmp_path):
    out = _cfg(tmp_path)
    # the internal invariant the corpus measurement relies on
    assert out["ownership"]["reached_by_an_entry"] == out["ownership"]["blocks"]
    assert out["ownership"]["orphaned"] == 0

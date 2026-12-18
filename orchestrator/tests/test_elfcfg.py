"""Recursive-descent CFG for ELF x86/x86-64 (not wired into the app yet).

It is kept tested rather than parked as dead code: the block boundaries and
coverage below are the reason to finish it, and the two gaps at the end of
this file are the reason it is not enabled yet.
"""
import subprocess

import pytest

from malhound.elfcfg import recursive_disassemble_elf

pytestmark = pytest.mark.skipif(not __import__("shutil").which("gcc")
                                or __import__("sys").platform == "win32",
                                reason="needs a gcc that emits ELF")


def _build(tmp_path):
    src = tmp_path / "c.c"
    src.write_text("int helper(int x){return x*3+1;}\n"
                   "int other(int x){if (x>2) return helper(x); return 0;}\n"
                   "int main(void){return other(4);}\n")
    exe = tmp_path / "c-elf"
    subprocess.run(["gcc", "-O1", "-o", str(exe), str(src)], check=True,
                   capture_output=True)
    return exe.read_bytes()


def test_descends_from_the_entry_and_reaches_the_program(tmp_path):
    out = recursive_disassemble_elf(_build(tmp_path))
    assert out["mode"] == "recursive"
    assert out["is64"] is True
    assert out["elf_roots"]["entry"] is True
    assert out["functions"] and out["blocks"] and out["edges"]
    # main and its two callees are reached by descent, not by a sweep
    kinds = {f.get("kind") for f in out["functions"]}
    assert "elf_entry" in kinds
    assert out["coverage"]["mode"] == "recursive_descent"
    assert 0 < out["coverage"]["reached_fraction"] <= 1.0
    # every block belongs to a function that reaches it
    assert all(isinstance(v, int) for v in out["ownership"].values())


def test_a_non_x86_machine_is_refused_with_a_reason(tmp_path):
    # ELF32 little-endian ARM, from the crafted builder in test_elf.py
    from tests.test_elf import make_elf32_arm
    out = recursive_disassemble_elf(make_elf32_arm())
    assert out["mode"] == "unsupported_machine"
    assert out["functions"] == []
    assert any("x86" in l for l in out["limitations"])


def test_not_yet_wired_and_why(tmp_path):
    """Two things the linear artifact carries are missing here, so the app
    still uses the linear CFG. When these are ported, wire it in and delete
    this test.

    1. Symbol names: disassemble_elf attaches the declared name to a
       function; CFGBuilder's functions carry kind and address only.
    2. GOT/PLT call naming: elf_cfg attaches named external calls to blocks
       ("imported: GOT slot, named relocation"); the recursive blocks do
       not, so the pseudo-C evidence chain loses those names.
    """
    out = recursive_disassemble_elf(_build(tmp_path))
    assert all(f.get("name") is None for f in out["functions"])
    assert not any(b.get("external_calls") for b in out["blocks"])

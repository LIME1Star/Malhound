"""ELF reader: crafted files, real system ELFs, and hostile mutations."""
import os
import random
import shutil
import struct
import subprocess
import sys

import pytest

from malhound.elf import parse_elf


def _elf_toolchain() -> bool:
    """A gcc here that emits ELF, which is what these fixtures need.

    The Windows CI runner has a MinGW gcc that produces PE, so a test that
    compiles a fixture and then parses it as ELF fails for a reason that has
    nothing to do with the ELF reader. Those tests are Linux/macOS only; the
    Windows job still covers every crafted-input ELF test in this file.
    """
    return sys.platform != "win32" and bool(shutil.which("gcc"))


def make_elf32_arm(text=b"\x00" * 64):
    """Minimal ELF32 LE ARM EXEC: 1 LOAD (r-x), sections NULL/.text/.shstrtab."""
    shstr = b"\0.text\0.shstrtab\0"
    hdr = 52
    phdr = 32
    text_off = hdr + phdr
    shstr_off = text_off + len(text)
    sh_off = shstr_off + len(shstr)
    ehdr = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\0" * 8
    ehdr += struct.pack("<HHIIIIIHHHHHH", 2, 0x28, 1, 0x8000 + text_off,
                        hdr, sh_off, 0, hdr, phdr, 1, 40, 3, 2)
    ph = struct.pack("<IIIIIIII", 1, 0, 0x8000, 0x8000,
                     shstr_off, shstr_off, 5, 0x1000)
    def sh(n, t, fl, addr, off, sz):
        return struct.pack("<IIIIIIIIII", n, t, fl, addr, off, sz, 0, 0, 1, 0)
    secs = (sh(0, 0, 0, 0, 0, 0)
            + sh(1, 1, 6, 0x8000 + text_off, text_off, len(text))
            + sh(7, 3, 0, 0, shstr_off, len(shstr)))
    return ehdr + ph + text + shstr + secs


def test_crafted_arm_elf_fields():
    r = parse_elf(make_elf32_arm())
    assert r["status"] == "ok"
    assert (r["class"], r["endian"], r["machine"], r["type"]) == (
        32, "little", "arm", "exec")
    assert [s["name"] for s in r["sections"]] == ["", ".text", ".shstrtab"]
    assert r["stripped"] is True
    assert any("No .symtab" in x for x in r["limitations"])
    assert r["segments"][0]["flags"] == "rx"


def test_not_elf_and_truncated():
    assert parse_elf(b"MZ" + b"\0" * 100)["status"] == "not_elf"
    assert parse_elf(b"\x7fELF")["status"] == "truncated"
    assert parse_elf(b"\x7fELF" + bytes([9, 9]) + b"\0" * 60)[
        "status"] == "unsupported"
    assert parse_elf(b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 20)[
        "status"] == "truncated"


def test_section_table_past_eof_is_an_anomaly_not_a_crash():
    d = bytearray(make_elf32_arm())
    struct.pack_into("<I", d, 32, len(d) + 5000)  # e_shoff beyond file
    r = parse_elf(bytes(d))
    assert r["sections"] == []
    assert any("past end of file" in a["message"] for a in r["anomalies"])


def test_wx_segment_and_entry_outside_exec_flagged():
    d = bytearray(make_elf32_arm())
    struct.pack_into("<I", d, 52 + 24, 7)   # p_flags rwx
    r = parse_elf(bytes(d))
    assert any("writable and executable" in a["message"]
               for a in r["anomalies"])
    d = bytearray(make_elf32_arm())
    struct.pack_into("<I", d, 24, 0x90000000)  # entry elsewhere
    r = parse_elf(bytes(d))
    assert "entry_outside_exec_segment" in r["indicators"]


def test_upx_signature_is_an_indicator_only():
    d = make_elf32_arm(text=b"UPX!" + b"\0" * 60)
    assert "upx_signature" in parse_elf(d)["indicators"]


def test_mutation_fuzz_never_raises():
    base = make_elf32_arm(b"\x01\x02\x03\x04" * 40)
    rng = random.Random(1234)
    for _ in range(3000):
        d = bytearray(base)
        for _ in range(rng.randint(1, 8)):
            d[rng.randrange(len(d))] = rng.randrange(256)
        if rng.random() < 0.3:
            d = d[:rng.randrange(len(d))]
        parse_elf(bytes(d))   # must return a dict, never raise


@pytest.mark.skipif(not os.path.exists("/bin/ls"), reason="no system ELF")
def test_real_system_elf_matches_readelf():
    import re
    import subprocess
    data = open("/bin/ls", "rb").read()
    if data[:4] != b"\x7fELF":
        pytest.skip("not ELF")
    r = parse_elf(data)
    out = subprocess.run(["readelf", "-d", "/bin/ls"], capture_output=True,
                         text=True).stdout
    assert r["needed"] == re.findall(r"Shared library: \[(.*?)\]", out)
    assert r["status"] == "ok" and r["imports"]


ARM_CODE = bytes.fromhex(
    "0100a0e3"   # 0x8054 mov r0, #1
    "000000eb"   # 0x8058 bl 0x8060
    "1eff2fe1"   # 0x805c bx lr
    "0000a0e3"   # 0x8060 mov r0, #0
    "1eff2fe1")  # 0x8064 bx lr


def test_arm_linear_disassembly_finds_call_target_and_entry():
    from malhound.disasm import disassemble_elf
    r = disassemble_elf(make_elf32_arm(ARM_CODE))
    assert r["arch"] == "arm" and r["instruction_count"] == 5
    kinds = {f["va"]: f["kind"] for f in r["functions"]}
    assert kinds == {"0x8054": "entry_point", "0x8060": "call_target"}
    call = [f for f in r["functions"] if f["va"] == "0x8060"][0]
    assert call["called_from"] == ["0x8058"]
    assert {"from": "0x8058", "to": "0x8060", "type": "bl"} in r["xrefs"]
    assert any("Thumb" in x or "No recursive" in x
               for x in r["limitations"])


def test_unsupported_arch_is_stated_not_skipped():
    from malhound.disasm import disassemble_elf
    d = bytearray(make_elf32_arm(ARM_CODE))
    struct.pack_into("<H", d, 18, 0xF3)  # riscv
    r = disassemble_elf(bytes(d))
    assert r["functions"] == [] and "instruction_count" not in r
    assert any("not supported" in x for x in r["limitations"])


def test_disassembly_of_garbage_elf_never_raises():
    from malhound.disasm import disassemble_elf
    base = make_elf32_arm(ARM_CODE)
    rng = random.Random(7)
    for _ in range(500):
        d = bytearray(base)
        for _ in range(rng.randint(1, 6)):
            d[rng.randrange(len(d))] = rng.randrange(256)
        r = disassemble_elf(bytes(d))
        assert isinstance(r["limitations"], list)


def test_elf_cfg_shapes_and_edge_integrity():
    from malhound.disasm import elf_cfg
    c = elf_cfg(make_elf32_arm(ARM_CODE))
    assert c["coverage"]["mode"] == "linear_sweep"
    starts = {b["start"] for b in c["blocks"]}
    assert "0x8054" in starts and "0x8060" in starts
    for e in c["edges"]:
        assert e["from"] in starts and e["to"] in starts
    assert {"from": "0x8054", "to": "0x8060", "type": "call"} in c["edges"] \
        or any(e["type"] == "call" and e["to"] == "0x8060"
               for e in c["edges"])
    f = {x["va"]: x for x in c["functions"]}
    assert "0x8060" in f and "0x8060" in f["0x8060"]["blocks"]
    assert any("linear sweep" in x for x in c["limitations"])


@pytest.mark.skipif(not os.path.exists("/bin/ls"), reason="no system ELF")
def test_elf_cfg_on_real_binary_has_consistent_edges():
    from malhound.disasm import elf_cfg
    d = open("/bin/ls", "rb").read()
    if d[:4] != b"\x7fELF":
        pytest.skip("not ELF")
    c = elf_cfg(d)
    starts = {b["start"] for b in c["blocks"]}
    assert len(c["blocks"]) > 100
    assert all(e["from"] in starts and e["to"] in starts for e in c["edges"])
    # every block belongs to at most one function
    seen = {}
    for fn in c["functions"]:
        for b in fn["blocks"]:
            assert b not in seen
            seen[b] = fn["va"]


def test_plt_map_requires_matching_counts_and_never_guesses():
    from malhound.disasm import plt_map
    elf = {"machine": "arm",
           "sections": [{"name": ".plt", "addr": "0x8e5c", "size": 20 + 36}],
           "plt_relocs": [{"name": "socket"}, {"name": "connect"},
                          {"name": "send"}]}
    m, why = plt_map(elf)
    assert why is None
    assert m == {0x8e5c + 20: "socket", 0x8e5c + 32: "connect",
                 0x8e5c + 44: "send"}
    elf["plt_relocs"].pop()
    m, why = plt_map(elf)
    assert m == {} and "does not match" in why
    elf["machine"] = "mips"
    assert plt_map(elf)[0] == {}


@pytest.mark.skipif(not os.path.exists("/bin/ls"), reason="no system ELF")
def test_plt_names_match_objdump_on_real_binary():
    import re
    import subprocess
    from malhound.disasm import disassemble_elf
    out = subprocess.run(["objdump", "-d", "-j", ".plt.sec", "/bin/ls"],
                         capture_output=True, text=True).stdout
    truth = {int(a, 16): n for a, n in
             re.findall(r"^([0-9a-f]+) <(\S+)@plt>:", out, re.M)}
    if not truth:
        pytest.skip("no .plt.sec in this system binary")
    r = disassemble_elf(open("/bin/ls", "rb").read())
    mine = {int(f["va"], 16): f["name"][:-4] for f in r["functions"]
            if f["kind"] == "plt_stub"}
    assert truth and all(mine.get(k) == v for k, v in truth.items())


def test_elf_cfg_coverage_has_real_fraction_not_zero_default():
    from malhound.disasm import elf_cfg
    c = elf_cfg(make_elf32_arm())["coverage"]
    assert c["mode"] == "linear_sweep"
    assert c["executable_bytes"] > 0 and c["reached_bytes"] > 0
    assert 0 < c["reached_fraction"] <= 1
    assert "not recursive reachability" in c["note"]


def _run_elf_static(tmp_path, monkeypatch, data: bytes):
    import threading

    from malhound.analysis.static_analysis import run_static_analysis
    from malhound.db import Store
    from malhound.jobs import JobContext
    from malhound.samples import import_sample

    monkeypatch.setenv("MALHOUND_EXPERIMENTAL_ELF", "1")
    store = Store(tmp_path / "data")
    inv = store.create_investigation("elf")
    f = tmp_path / "sample.bin"
    f.write_bytes(data)
    sid = import_sample(store, inv, f)
    ctx = JobContext(store, store.job_create("static", "sample", sid),
                     threading.Event())
    run_static_analysis(store, ctx, sid)
    rid = store.runs_for(sid, "static")[-1]["id"]
    st = store.stage_statuses(rid)
    states = {k: v["status"] for k, v in st.items()}
    details = {k: v.get("detail", "") for k, v in st.items()}
    store.close()
    return states, details


def test_elf_static_run_records_the_work_it_actually_did(tmp_path,
                                                        monkeypatch):
    states, details = _run_elf_static(tmp_path, monkeypatch,
                                      make_elf32_arm())
    assert states["structure"] == "completed"
    assert states["imports"] in ("completed", "completed_empty")
    assert states["exports"] in ("completed", "completed_empty")
    assert states["entropy"] == "completed"
    assert states["strings"] == "completed"
    assert states["iocs"] == "completed"
    assert states["decode"] in ("completed", "completed_empty")
    assert "skipped" not in states.values()
    assert "ELF32 arm" in details["structure"]


def test_capability_matrix_states_every_feature_with_a_reason(tmp_path,
                                                             monkeypatch):
    """What this build can do for this exact ELF is recorded once, with a
    reason per feature, instead of being inferred by each reader."""
    import threading

    from malhound.analysis.static_analysis import run_static_analysis
    from malhound.db import Store
    from malhound.jobs import JobContext
    from malhound.samples import import_sample

    monkeypatch.setenv("MALHOUND_EXPERIMENTAL_ELF", "1")
    store = Store(tmp_path / "data")
    inv = store.create_investigation("m")
    f = tmp_path / "m.elf"
    f.write_bytes(make_elf32_arm())
    sid = import_sample(store, inv, f)
    ctx = JobContext(store, store.job_create("static", "sample", sid),
                     threading.Event())
    run_static_analysis(store, ctx, sid)
    row = [x for x in store.findings_for(sid)
           if x["kind"] == "capability_matrix"]
    assert len(row) == 1
    m = row[0]["data"]
    assert (m["format"], m["machine"], m["class"]) == ("elf", "arm", 32)
    states = {r["feature"]: r["state"] for r in m["features"]}
    assert states["disassembly"] == "supported"
    assert states["control-flow graph"] == "experimental"
    assert states["behaviour labels"] == "unsupported"
    assert states["dynamic analysis"] == "unsupported"
    assert all(r["note"] for r in m["features"])
    store.close()


def test_capability_matrix_marks_an_undecoded_architecture_unsupported():
    """A RISC-V ELF has structure support and no decoder; the matrix says
    so rather than leaving a reader to discover it from an empty listing."""
    from malhound.analysis.elf_analysis import _capability_matrix
    d = bytearray(make_elf32_arm())
    struct.pack_into("<H", d, 18, 243)  # e_machine = EM_RISCV
    m = _capability_matrix(parse_elf(bytes(d)))
    states = {r["feature"]: r["state"] for r in m["features"]}
    assert m["machine"] == "riscv" or states["disassembly"] == "unsupported"
    assert states["disassembly"] == "unsupported"
    note = [r["note"] for r in m["features"]
            if r["feature"] == "disassembly"][0]
    assert "not supported" in note or "decoder" in note


def test_malformed_elf_names_the_stages_it_could_not_do(tmp_path,
                                                       monkeypatch):
    states, details = _run_elf_static(
        tmp_path, monkeypatch, b"\x7fELF" + bytes([9, 9]) + b"\0" * 60)
    assert states["structure"] == "completed"
    assert states["imports"] == "skipped"
    assert states["exports"] == "skipped"
    assert states["entropy"] == "skipped"
    assert "no ELF header" in details["imports"]
    assert states["strings"] == "completed"


@pytest.mark.skipif(not _elf_toolchain(),
                    reason="no ELF toolchain (gcc that emits ELF)")
def test_defined_function_symbols_give_real_boundaries(tmp_path):
    """A defined STT_FUNC symbol is an exact boundary the binary declares
    about itself, and it outranks a call-target guess."""
    from malhound.disasm import disassemble_elf, elf_cfg
    src = tmp_path / "t.c"
    src.write_text("static int helper(int x){return x*3+1;}\n"
                   "int main(void){return helper(4);}\n")
    exe = tmp_path / "t-elf"
    subprocess.run(["gcc", "-O0", "-g", "-o", str(exe), str(src)],
                   check=True, capture_output=True)
    data = exe.read_bytes()

    syms = {s["name"]: s for s in parse_elf(data)["function_symbols"]}
    assert {"main", "helper"} <= set(syms)
    assert int(syms["helper"]["size"]) > 0

    out = disassemble_elf(data)
    named = {f.get("name"): f for f in out["functions"] if f.get("name")}
    assert "main" in named and "helper" in named
    assert named["helper"]["kind"] == "symbol"
    assert named["helper"]["candidate"] is False
    assert out["function_sources"]["symbol"] >= 2
    # The address the symbol table gives is the address we report.
    assert int(named["main"]["va"], 16) == int(syms["main"]["addr"], 16)

    cfg = elf_cfg(data)
    helper = [f for f in cfg["functions"]
              if f.get("name") == "helper"][0]
    assert helper["boundary"] == "symbol_size"
    assert helper["blocks"]


@pytest.mark.skipif(not _elf_toolchain() or not shutil.which("readelf"),
                    reason="no ELF toolchain or no readelf")
def test_eh_frame_matches_readelf_exactly_on_a_built_binary(tmp_path):
    """The FDE walk agrees with readelf range for range, on a binary this
    test builds itself.

    It used to compare against /bin/ls. That comparison is not portable:
    the ubuntu-latest runner image's ls disagreed with our walk on 7 ranges
    whose addresses (0x4f0001..0x584005) are far outside the executable
    segment of any ls reproducible here - Ubuntu 22.04 (coreutils 8.32),
    Ubuntu 24.04 (9.4) and Debian trixie (9.7) all match exactly. A
    fixture keeps the check exact and deterministic; the system binary is
    still checked below, bounded to the ranges that can be function
    boundaries at all.
    """
    import re
    import subprocess as sp
    src = tmp_path / "f.c"
    src.write_text(
        "int helper(int x){return x*3+1;}\n"
        "int other(int x){return helper(x)-2;}\n"
        "int main(void){return other(4);}\n")
    exe = tmp_path / "f-elf"
    sp.run(["gcc", "-O2", "-o", str(exe), str(src)], check=True,
           capture_output=True)
    data = exe.read_bytes()
    out = sp.run(["readelf", "--debug-dump=frames", str(exe)],
                 capture_output=True, text=True).stdout
    truth = {int(a, 16): int(b, 16) - int(a, 16) for a, b in
             re.findall(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", out)}
    assert truth, "readelf printed no frames for the fixture"
    mine = {f["start"]: f["size"] for f in parse_elf(data)["eh_frame"]["fdes"]}
    assert set(mine) == set(truth)
    assert all(mine[k] == truth[k] for k in truth)


@pytest.mark.skipif(not os.path.exists("/bin/ls") or
                    not shutil.which("readelf"), reason="no /bin/ls/readelf")
def test_eh_frame_covers_every_range_readelf_puts_in_executable_code():
    """On whatever system binary this machine has: every unwind range
    readelf reports inside an executable segment is one we report too, at
    the same size. Ranges readelf prints outside executable code are not
    boundaries anything could report, so they are not compared."""
    import re
    import subprocess as sp
    data = open("/bin/ls", "rb").read()
    elf = parse_elf(data)
    exec_ranges = [(int(s["vaddr"], 16), int(s["vaddr"], 16) + s["memsz"])
                   for s in elf["segments"]
                   if s["type"] == "LOAD" and "x" in s["flags"]]

    def in_code(addr: int) -> bool:
        return any(lo <= addr < hi for lo, hi in exec_ranges)

    out = sp.run(["readelf", "--debug-dump=frames", "/bin/ls"],
                 capture_output=True, text=True).stdout
    truth = {int(a, 16): int(b, 16) - int(a, 16) for a, b in
             re.findall(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", out)}
    truth = {k: v for k, v in truth.items() if in_code(k)}
    if not truth:
        pytest.skip("readelf printed no frames inside executable code")
    eh = elf["eh_frame"]
    mine = {f["start"]: f["size"] for f in eh["fdes"]}
    if eh["status"] != "ok":
        # The walk stopped on something it does not implement (a record cap,
        # an encoding, a length). It says so in the product's own output and
        # in the report, which is the contract: a disclosed partial walk,
        # never a silent short list. Ubuntu 26.04's ls (uutils coreutils, a
        # Rust multicall binary) lands here.
        assert eh["limitations"], eh
        return
    missing = sorted(set(truth) - set(mine))
    assert not missing, (eh["status"], eh["limitations"][:3],
                         [hex(a) for a in missing[:10]])
    assert all(mine[k] == truth[k] for k in truth)


@pytest.mark.skipif(not _elf_toolchain() or not shutil.which("strip"),
                    reason="no ELF toolchain or no strip")
def test_stripped_binary_gets_boundaries_from_unwind_metadata(tmp_path):
    from malhound.disasm import disassemble_elf
    src = tmp_path / "s.c"
    src.write_text("static int helper(int x){return x+1;}\n"
                   "int main(void){return helper(2);}\n")
    exe = tmp_path / "s-elf"
    subprocess.run(["gcc", "-O0", "-g", "-o", str(exe), str(src)],
                   check=True, capture_output=True)
    nm = subprocess.run(["nm", "--defined-only", str(exe)],
                        capture_output=True, text=True).stdout
    main_addr = None
    for ln in nm.splitlines():
        parts = ln.split()
        if len(parts) >= 3 and parts[-1] == "main":
            main_addr = int(parts[0], 16)
    assert main_addr
    subprocess.run(["strip", str(exe)], check=True, capture_output=True)
    data = exe.read_bytes()
    elf = parse_elf(data)
    assert elf["eh_frame"]["status"] == "ok"
    assert any(f["start"] == main_addr for f in elf["eh_frame"]["fdes"])
    out = disassemble_elf(data)
    assert out["function_sources"].get("eh_frame", 0) > 0
    fn = [f for f in out["functions"]
          if int(f["va"], 16) == main_addr][0]
    assert fn["kind"] == "eh_frame" and fn.get("size", 0) > 0
    assert not any("No function symbols and no usable .eh_frame" in x
                   for x in out["limitations"])


@pytest.mark.skipif(not _elf_toolchain(),
                    reason="no ELF toolchain (gcc that emits ELF)")
def test_malformed_eh_frame_is_bounded_and_reported(tmp_path):
    from malhound.disasm import disassemble_elf
    src = tmp_path / "m.c"
    src.write_text("int main(void){return 0;}\n")
    exe = tmp_path / "m-elf"
    subprocess.run(["gcc", "-O0", "-o", str(exe), str(src)],
                   check=True, capture_output=True)
    data = bytearray(exe.read_bytes())
    sec = next(s for s in parse_elf(bytes(data))["sections"]
               if s["name"] == ".eh_frame")
    off = int(sec["offset"], 16)
    # A 64-bit length marker the parser does not implement, at the first
    # record after the CIE.
    struct.pack_into("<I", data, off + 24, 0xFFFFFFFF)
    elf = parse_elf(bytes(data))
    eh = elf["eh_frame"]
    assert eh["status"] == "partial"
    assert eh["limitations"]
    assert all(isinstance(f["start"], int) for f in eh["fdes"])
    out = disassemble_elf(bytes(data))
    assert out["functions"]


@pytest.mark.skipif(not _elf_toolchain(),
                    reason="no ELF toolchain (gcc that emits ELF)")
def test_pseudocode_and_report_carry_the_disassembly_evidence(tmp_path,
                                                             monkeypatch):
    """The lifted code and the HTML report must repeat the names and the
    limitations the listing established, not a separate opinion."""
    from malhound.cli import dispatch
    monkeypatch.setenv("MALHOUND_EXPERIMENTAL_ELF", "1")
    src = tmp_path / "p.c"
    src.write_text("#include <stdio.h>\n"
                   "int f(int (*p)(const char*)){return p(\"x\");}\n"
                   "int main(void){puts(\"hi\"); return f(puts);}\n")
    exe = tmp_path / "p-elf"
    subprocess.run(["gcc", "-O2", "-fno-plt", "-o", str(exe), str(src)],
                   check=True, capture_output=True)
    d = str(tmp_path / "data")
    inv = dispatch("create_investigation", {"name": "p", "data_dir": d})["id"]
    sid = dispatch("import_sample", {"investigation_id": inv,
                                    "path": str(exe),
                                    "data_dir": d})["sample_id"]
    dispatch("run_static_analysis", {"sample_id": sid, "data_dir": d})
    dispatch("run_disassembly", {"sample_id": sid, "data_dir": d})
    dispatch("run_recursive_disasm", {"sample_id": sid, "data_dir": d})
    pc = dispatch("run_pseudoc", {"sample_id": sid, "data_dir": d})
    text = "\n".join((pc.get("pseudocode") or {}).values())
    assert "puts();  /* imported: GOT slot, named relocation */" in text
    assert "target not resolvable statically" in text  # the pointer call

    dest = str(tmp_path / "report.html")
    dispatch("export_report", {"investigation_id": inv, "dest": dest,
                               "data_dir": d})
    html = open(dest, encoding="utf-8").read()
    assert "Analysis capability for this file" in html
    assert "GOT slot" in html or "PLT stub" in html
    assert "Disassembly limitations" in html
    assert "could not be attributed" in html
    # Linear sweep is never presented as reachability, in the graph summary
    # the UI reads or in the report.
    cov = dispatch("get_cfg_summary", {"sample_id": sid, "data_dir": d})
    cov = cov.get("coverage") or cov
    # x86-64 goes through recursive descent now; the linear sweep remains
    # for machines the descent does not implement (ARM, AArch64, MIPS).
    assert cov["mode"] == "recursive_descent"
    assert "Recursive descent" in cov["note"]
    # The report repeats whichever measure the listing produced, by name.
    assert "Coverage mode" in html and "recursive_descent" in html
    assert "Reachability:" in html
    assert "From the file's declared function entry points" in html
    assert "From the file's declared function entry points" in html
    # Named external targets and unresolved control flow are both explicit.
    assert "no body in this file" in html
    blocks = dispatch("get_cfg", {"sample_id": sid, "data_dir": d})
    assert blocks.get("available") is True
    assert blocks["functions"] and blocks["blocks"]
    assert any(b.get("external_calls") for b in blocks["blocks"])


def test_missing_eh_frame_is_stated_not_assumed():
    elf = parse_elf(make_elf32_arm())
    assert elf["eh_frame"]["status"] == "absent"
    assert elf["eh_frame"]["fdes"] == []
    assert elf["eh_frame"]["limitations"]


@pytest.mark.skipif(not _elf_toolchain(),
                    reason="no ELF toolchain (gcc that emits ELF)")
def test_external_calls_are_inspectable_and_never_become_nodes(tmp_path):
    """A named call with no body in the file is listed for inspection, and
    the graph never gains a node or an edge that would imply an internal
    destination."""
    from malhound.callgraphview import summarize
    from malhound.disasm import elf_cfg
    src = tmp_path / "x.c"
    src.write_text("#include <stdio.h>\n"
                   "int main(void){puts(\"hi\"); return 0;}\n")
    exe = tmp_path / "x-elf"
    subprocess.run(["gcc", "-O2", "-fno-plt", "-o", str(exe), str(src)],
                   check=True, capture_output=True)
    cfg = elf_cfg(exe.read_bytes())
    s = summarize(cfg)
    assert s["external_call_count"] >= 1
    assert "puts" in {e["name"] for e in s["external_calls"]}
    assert all(e["block"] in {b["start"] for b in cfg["blocks"]}
               for e in s["external_calls"])
    starts = {b["start"] for b in cfg["blocks"]}
    for e in cfg["edges"]:
        assert e["from"] in starts and e["to"] in starts
    assert "never drawn as nodes" in s["note"]
    assert "not reachability" in s["note"]


@pytest.mark.skipif(not _elf_toolchain(),
                    reason="no ELF toolchain (gcc that emits ELF)")
def test_block_attribution_only_from_metadata(tmp_path):
    """Every block a function claims must lie inside the boundary that
    function declares, and anything left over is reported, not absorbed."""
    from malhound.disasm import elf_cfg
    src = tmp_path / "b.c"
    src.write_text("static int helper(int x){return x*7;}\n"
                   "int main(void){return helper(3);}\n")
    exe = tmp_path / "b-elf"
    subprocess.run(["gcc", "-O2", "-g", "-o", str(exe), str(src)],
                   check=True, capture_output=True)
    cfg = elf_cfg(exe.read_bytes())
    for f in cfg["functions"]:
        if not f.get("size"):
            continue
        lo = int(f["va"], 16)
        hi = lo + int(f["size"])
        for b in f["blocks"]:
            assert lo <= int(b, 16) < hi, (f["va"], b, f["boundary"])
    covered = {b for f in cfg["functions"] for b in f["blocks"]}
    orphans = [b["start"] for b in cfg["blocks"]
               if b["start"] not in covered]
    if orphans:
        assert any("no unwind range covers them" in x
                   for x in cfg["limitations"])


@pytest.mark.skipif(not _elf_toolchain(),
                    reason="no ELF toolchain (gcc that emits ELF)")
def test_entry_reachability_is_a_separate_measure_from_decoding(tmp_path):
    """Reached is not decoded: a dynamically linked executable's entry point
    reaches only the startup path, and both figures are reported."""
    from malhound.disasm import elf_cfg
    src = tmp_path / "r.c"
    src.write_text("static int helper(int x){return x*5;}\n"
                   "int main(void){return helper(6);}\n")
    exe = tmp_path / "r-elf"
    subprocess.run(["gcc", "-O2", "-g", "-o", str(exe), str(src)],
                   check=True, capture_output=True)
    cfg = elf_cfg(exe.read_bytes())
    r = cfg["reachability"]
    assert r["mode"] == "direct_edges"
    assert 0 < r["reached_blocks"] < r["decoded_blocks"]
    assert (0 < r["reached_instruction_bytes"]
            <= r["decoded_instruction_bytes"])
    assert "different measure" in r["note"]
    fn = r["from_declared_functions"]
    assert fn["reached_blocks"] >= r["reached_blocks"]
    assert fn["mode"] == "direct_edges_from_declared_functions"
    assert "not reachability from the program entry point" in fn["note"]


@pytest.mark.skipif(not _elf_toolchain(),
                    reason="no ELF toolchain (gcc that emits ELF)")
def test_shared_object_is_not_walked_as_an_executable(tmp_path):
    from malhound.disasm import elf_cfg
    src = tmp_path / "s.c"
    src.write_text("int add(int a,int b){return a+b;}\n"
                   "int sub2(int a,int b){return a-b;}\n")
    so = tmp_path / "libs.so"
    subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-o", str(so),
                    str(src)], check=True, capture_output=True)
    cfg = elf_cfg(so.read_bytes())
    r = cfg["reachability"]
    assert r["mode"] == "not_applicable"
    assert r["reached_blocks"] is None
    assert "no entry point" in r["reason"]
    assert any("shared object is not walked" in x for x in cfg["limitations"])
    fn = r["from_declared_functions"]
    assert fn["reached_blocks"] > 0
    assert fn["mode"] == "direct_edges_from_declared_functions"


def test_reachability_stays_inside_the_block_list_and_reports_its_cap():
    from malhound.disasm import direct_reachability
    blocks = [{"start": "0x10", "instructions": [{"bytes": "9090"}]},
              {"start": "0x12", "instructions": [{"bytes": "90"}]},
              {"start": "0x13", "instructions": [{"bytes": "90"}]}]
    edges = [{"from": "0x10", "to": "0x12", "type": "jump"},
             {"from": "0x12", "to": "0x13", "type": "jump"},
             {"from": "0x13", "to": "0xdead", "type": "call"}]
    r = direct_reachability(blocks, edges, ["0x10"])
    assert r["reached_blocks"] == 3          # 0xdead is not a block
    assert r["reached_instruction_bytes"] == 4
    assert r["truncated"] is False
    capped = direct_reachability(blocks, edges, ["0x10"], cap=1)
    assert capped["truncated"] is True
    assert capped["reached_blocks"] == 1
    assert direct_reachability(blocks, edges, ["0x99"])["reached_blocks"] == 0


def test_unresolved_control_flow_is_marked_not_guessed(tmp_path):
    """A block that ends in a branch or call with no static target carries no
    edge and is marked, so "no edge" and "unresolved" are distinguishable."""
    from malhound.disasm import elf_cfg
    import subprocess as sp
    if not _elf_toolchain():
        pytest.skip("no ELF toolchain (gcc that emits ELF)")
    src = tmp_path / "u.c"
    src.write_text("int f(int (*p)(void)){return p();}\n"
                   "int main(void){return f(main);}\n")
    exe = tmp_path / "u-elf"
    sp.run(["gcc", "-O2", "-o", str(exe), str(src)], check=True,
           capture_output=True)
    cfg = elf_cfg(exe.read_bytes())
    marked = [b for b in cfg["blocks"] if b.get("unresolved_control_flow")]
    assert marked, "an indirect call should leave a marked block"
    assert cfg["unresolved_control_flow_blocks"] == len(marked)
    assert any("unresolved_control_flow" in x for x in cfg["limitations"])
    # A marked block has no outgoing edge of any kind.
    starts = {b["start"] for b in marked}
    assert not [e for e in cfg["edges"] if e["from"] in starts]
    """A PLT-less call is named only when the computed slot matches a named
    dynamic relocation; anything else is counted, never guessed."""
    from malhound.disasm import attribute_got_calls
    insn = {"va": "0x1000", "size": 6, "mnemonic": "call",
            "operands": "qword ptr [rip + 0x10]"}
    hit = dict(insn)
    attribute_got_calls([hit], {"got_relocs": [
        {"offset": "0x1016", "name": "puts", "type": "GLOB_DAT"}]})
    assert hit["callee"] == "puts" and hit["callee_source"] == "got"

    miss = dict(insn)
    counts = attribute_got_calls([miss], {"got_relocs": [
        {"offset": "0x9999", "name": "puts", "type": "GLOB_DAT"}]})
    assert "callee" not in miss
    assert counts == {"got": 0, "unresolved_indirect": 1}

    bare = dict(insn)
    assert attribute_got_calls([bare], {}) == {"got": 0,
                                               "unresolved_indirect": 1}
    assert "callee" not in bare


@pytest.mark.skipif(not _elf_toolchain(),
                    reason="no ELF toolchain (gcc that emits ELF)")
def test_plt_less_binary_names_its_calls_and_counts_the_rest(tmp_path):
    from malhound.disasm import disassemble_elf, elf_cfg
    src = tmp_path / "g.c"
    src.write_text("#include <stdio.h>\n"
                   "int f(int (*p)(const char*)){return p(\"x\");}\n"
                   "int main(void){puts(\"hi\"); return f(puts);}\n")
    exe = tmp_path / "g-elf"
    subprocess.run(["gcc", "-O2", "-fno-plt", "-o", str(exe), str(src)],
                   check=True, capture_output=True)
    data = exe.read_bytes()
    out = disassemble_elf(data)
    calls = [i for i in out["_instructions"]
             if i["mnemonic"].startswith("call")]
    got = [i for i in calls if i.get("callee_source") == "got"]
    assert got and any(i["callee"] == "puts" for i in got)
    reg = [i for i in calls if i["operands"] == "rax"]
    assert reg and all("callee" not in i for i in reg)
    assert out["call_attribution"]["unresolved_indirect"] >= 1
    assert any("could not be attributed" in x for x in out["limitations"])

    cfg = elf_cfg(data)
    ext = [c for b in cfg["blocks"] for c in (b.get("external_calls") or [])]
    assert any(c["name"] == "puts" and c["source"] == "got" for c in ext)
    assert any("no body in this file" in x for x in cfg["limitations"])


@pytest.mark.skipif(not _elf_toolchain() or not shutil.which("strip"),
                    reason="no ELF toolchain or no strip")
def test_stripped_elf_falls_back_to_unwind_metadata_not_just_guesses(tmp_path):
    """Stripping removes symbols, not .eh_frame: the boundaries that remain
    come from the unwind table, and the heuristic limitation is not claimed
    when it does not apply."""
    from malhound.disasm import disassemble_elf
    src = tmp_path / "t.c"
    src.write_text("int main(void){return 0;}\n")
    exe = tmp_path / "t-elf"
    subprocess.run(["gcc", "-O0", "-g", "-o", str(exe), str(src)],
                   check=True, capture_output=True)
    subprocess.run(["strip", str(exe)], check=True, capture_output=True)
    out = disassemble_elf(exe.read_bytes())
    assert out["function_sources"].get("symbol", 0) == 0
    assert out["function_sources"].get("eh_frame", 0) > 0
    assert not any("call target or a PLT stub" in x
                   for x in out["limitations"])


def test_without_symbols_or_unwind_metadata_the_heuristic_is_stated():
    from malhound.disasm import disassemble_elf
    out = disassemble_elf(make_elf32_arm())
    assert out["function_sources"].get("eh_frame", 0) == 0
    assert any("call target or a PLT stub" in x
               for x in out["limitations"])


@pytest.mark.skipif(not _elf_toolchain(), reason="no ELF toolchain")
def test_eh_frame_cap_is_high_enough_for_a_big_rust_binary_and_still_bounded(
        tmp_path):
    """The entry cap must not cut a real modern Linux binary short, and must
    still stop a hostile one.

    Ubuntu 26.04 ships uutils coreutils: /bin/ls is one 11.5 MB Rust
    multicall binary, and its .eh_frame is the biggest unwind table the
    product meets in normal use. The cap is above it and still bounded;
    when a file does reach the cap the walk says so and says what that
    costs, instead of returning a short list that looks complete.
    """
    import subprocess as sp
    from malhound.elf import parse_eh_frame, parse_elf

    src = tmp_path / "big.c"
    body = "".join(f"int f{i}(int x){{return x+{i};}}\n" for i in range(400))
    src.write_text(body + "int main(void){return f1(2);}\n")
    exe = tmp_path / "big-elf"
    sp.run(["gcc", "-O1", "-o", str(exe), str(src)], check=True,
           capture_output=True)
    data = exe.read_bytes()
    elf = parse_elf(data)
    sec = next(s for s in elf["sections"] if s["name"] == ".eh_frame")
    full = parse_eh_frame(data, sec, elf["class"] == 64)
    assert full["status"] == "ok" and len(full["fdes"]) > 100
    assert full["limitations"] == []

    capped = parse_eh_frame(data, sec, elf["class"] == 64, limit=50)
    assert capped["status"] == "partial"
    assert len(capped["fdes"]) == 50
    assert any("cap" in l and "missing" in l for l in capped["limitations"])

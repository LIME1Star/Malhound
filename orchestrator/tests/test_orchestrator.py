"""Orchestrator tests: store, samples, strings, static pipeline, jobs."""
import json
import struct
import time
from pathlib import Path

import pytest

from malhound.db import Store
from malhound.cli import dispatch
from malhound.jobs import JobRunner
from malhound.samples import DuplicateSampleError, import_sample, sample_bytes
from malhound.strings import classify, extract_strings
from malhound.analysis.static_analysis import run_static_analysis
from malhound.jobs import JobContext
import threading


def make_min_pe(path: Path) -> Path:
    """Minimal PE32 recognized by the C core (mirrors the C fixture)."""
    b = bytearray(0xA00)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", b, 0x84, 0x014C)
    struct.pack_into("<H", b, 0x86, 2)
    struct.pack_into("<H", b, 0x94, 224)
    struct.pack_into("<H", b, 0x96, 0x0102)
    o = 0x98
    struct.pack_into("<H", b, o, 0x10B)
    struct.pack_into("<I", b, o + 16, 0x1000)
    struct.pack_into("<I", b, o + 28, 0x400000)
    struct.pack_into("<I", b, o + 32, 0x1000)
    struct.pack_into("<I", b, o + 36, 0x200)
    struct.pack_into("<I", b, o + 56, 0x3000)
    struct.pack_into("<I", b, o + 60, 0x400)
    struct.pack_into("<H", b, o + 68, 3)
    struct.pack_into("<I", b, o + 92, 16)
    struct.pack_into("<I", b, o + 96 + 8, 0x2000)
    struct.pack_into("<I", b, o + 96 + 12, 40)
    s = 0x98 + 224
    b[s:s + 5] = b".text"
    struct.pack_into("<IIII", b, s + 8, 0x200, 0x1000, 0x200, 0x400)
    struct.pack_into("<I", b, s + 36, 0x60000020)
    b[s + 40:s + 46] = b".idata"
    struct.pack_into("<IIII", b, s + 48, 0x300, 0x2000, 0x300, 0x600)
    struct.pack_into("<I", b, s + 76, 0x40000040)
    b[0x400] = 0xC3
    struct.pack_into("<I", b, 0x600, 0x2100)
    struct.pack_into("<I", b, 0x60C, 0x2140)
    struct.pack_into("<I", b, 0x610, 0x2200)
    struct.pack_into("<I", b, 0x700, 0x2160)
    b[0x740:0x74C] = b"KERNEL32.dll"
    struct.pack_into("<I", b, 0x800, 0x2160)
    b[0x762:0x76D] = b"ExitProcess"
    path.write_bytes(bytes(b))
    return path


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "data")
    yield s
    s.close()


@pytest.fixture()
def pe_file(tmp_path):
    return make_min_pe(tmp_path / "sample.exe")


def test_investigation_crud(store):
    inv = store.create_investigation("case-1")
    assert store.list_investigations()[0]["name"] == "case-1"
    store.rename_investigation(inv, "case-2")
    assert store.list_investigations()[0]["name"] == "case-2"
    store.delete_investigation(inv)
    assert store.list_investigations() == []


def test_import_sample_hashes_and_dedup(store, pe_file, tmp_path):
    inv = store.create_investigation("case")
    sid = import_sample(store, inv, pe_file)
    s = store.get_sample(sid)
    assert len(s["sha256"]) == 64 and len(s["md5"]) == 32 and len(s["sha1"]) == 40
    assert s["size"] == pe_file.stat().st_size
    assert s["detected_type"] == "pe"
    # stored original is read-only and content-identical
    stored = Path(s["stored_path"])
    assert stored.read_bytes() == pe_file.read_bytes()
    assert not (stored.stat().st_mode & 0o200)
    # source is untouched (import never executes or mutates)
    assert pe_file.read_bytes() == stored.read_bytes()
    with pytest.raises(DuplicateSampleError) as exc:
        import_sample(store, inv, pe_file)
    assert exc.value.existing_sample_id == sid
    # same hash allowed in a different investigation
    inv2 = store.create_investigation("other")
    assert import_sample(store, inv2, pe_file) != sid


def test_strings_classification():
    data = (b"\x00http://evil.example.com/x\x00" + b"192.168.0.1:443\x00"
            + b"C:\\Windows\\System32\x00" + b"HKLM\\Software\\Bad\x00"
            + b"cmd.exe /c whoami\x00" + b"just some text\x00")
    ss = {s.value: s for s in extract_strings(data)}
    assert ss["http://evil.example.com/x"].classification == "url"
    assert ss["192.168.0.1:443"].classification == "ip"
    assert ss["C:\\Windows\\System32"].classification == "path"
    assert ss["HKLM\\Software\\Bad"].classification == "registry"
    assert ss["cmd.exe /c whoami"].classification == "command"
    assert ss["just some text"].classification == "none"
    assert all(s.offset >= 0 for s in ss.values())


def test_utf16_extraction():
    s = "hello world wide"
    data = s.encode("utf-16le") + b"\x00\x00"
    hits = [x for x in extract_strings(data) if x.encoding == "utf16le"]
    assert any(h.value == s for h in hits)


def test_static_pipeline(store, pe_file):
    inv = store.create_investigation("case")
    sid = import_sample(store, inv, pe_file)
    ctx = JobContext(store, store.job_create("static", "sample", sid),
                     threading.Event())
    run_static_analysis(store, ctx, sid)
    sample = store.get_sample(sid)
    assert sample["analysis_status"] == "static_complete"
    stages = {f["stage"] for f in store.findings_for(sid)}
    assert {"structure", "imports", "strings", "entropy"} <= stages
    struct = [f for f in store.findings_for(sid, "structure")
              if f["kind"] == "pe_structure"][0]["data"]
    assert struct["machine"].startswith("x86")
    assert struct["sections"] == 2
    imps = store.findings_for(sid, "imports")
    assert any(d["data"]["dll"] == "KERNEL32.dll" for d in imps)
    job = store.jobs()[0]
    assert job["status"] == "pending" or job["status"]  # row exists


def test_static_pipeline_extracts_iocs_from_strings(store, tmp_path):
    pe = make_min_pe(tmp_path / "ioc.exe")
    with open(pe, "ab") as f:
        f.write(b"\x00http://c2.badhost.example/beacon\x00"
                b"193.168.4.4\x00")
    inv = store.create_investigation("case")
    sid = import_sample(store, inv, pe)
    ctx = JobContext(store, store.job_create("static", "sample", sid),
                     threading.Event())
    run_static_analysis(store, ctx, sid)
    fnd = [f for f in store.findings_for(sid, "iocs")
           if f["kind"] == "static_iocs"]
    assert len(fnd) == 1
    iocs = fnd[0]["data"]["iocs"]
    assert "http://c2.badhost.example/beacon" in iocs["urls"]
    assert "193.168.4.4" in iocs["ipv4"]
    assert "not evidence" in fnd[0]["data"]["note"]
    # empty categories are reported, not omitted
    assert iocs["btc_wallets"] == []


def test_static_pipeline_rejects_non_pe(store, tmp_path):
    bad = tmp_path / "notpe.bin"
    bad.write_bytes(b"definitely not a pe" * 10)
    inv = store.create_investigation("case")
    sid = import_sample(store, inv, bad)
    ctx = JobContext(store, store.job_create("static", "sample", sid),
                     threading.Event())
    run_static_analysis(store, ctx, sid)
    # Unknown type: generic stages still run, status says partial.
    assert store.get_sample(sid)["analysis_status"] == \
        "static_partial_unknown_type"
    kinds = [f["kind"] for f in store.findings_for(sid, "structure")]
    assert "unsupported_file" in kinds  # failure recorded, not omitted
    assert store.findings_for(sid, "strings")  # type-independent stage ran


def test_static_pipeline_marks_bad_mz_as_failed(store, tmp_path):
    bad = tmp_path / "bad.exe"
    bad.write_bytes(b"MZ" + b"\0" * 40)
    inv = store.create_investigation("case")
    sid = import_sample(store, inv, bad)
    ctx = JobContext(store, store.job_create("static", "sample", sid),
                     threading.Event())
    run_static_analysis(store, ctx, sid)
    assert store.get_sample(sid)["analysis_status"] == "static_failed_not_pe"


def test_job_runner_success_and_cancel(store):
    runner = JobRunner(store)
    done = threading.Event()

    def work(ctx):
        for i in range(5):
            ctx.check_canceled()
            ctx.progress(i / 5)
        done.set()

    jid = runner.submit("test", "sample", 1, work)
    assert done.wait(5)
    time.sleep(0.1)
    job = [j for j in store.jobs() if j["id"] == jid][0]
    assert job["status"] == "completed"

    def slow(ctx):
        while True:
            time.sleep(0.01)
            ctx.check_canceled()

    jid2 = runner.submit("test", "sample", 1, slow)
    assert runner.cancel(jid2)
    for _ in range(100):
        time.sleep(0.05)
        job = [j for j in store.jobs() if j["id"] == jid2][0]
        if job["status"] == "canceled":
            break
    else:
        pytest.fail("job was not canceled")


def test_hypotheses_and_evidence(store, pe_file):
    inv = store.create_investigation("case")
    sid = import_sample(store, inv, pe_file)
    hid = store.add_hypothesis(
        sid, kind="possible_network_communication",
        explanation="The binary imports networking APIs.",
        source="static", confidence="low",
        confidence_basis="Import presence alone does not show the API is called.")
    fid = store.add_finding(sid, "imports", "imported_dll",
                            {"dll": "WS2_32.dll", "functions": []})
    store.add_evidence(hid, direction="supporting", ref_type="finding",
                       ref_id=fid, detail={"note": "WS2_32 imported"})
    store.add_evidence(hid, direction="missing", ref_type="runtime_event",
                       ref_id=None, detail={"note": "no runtime run yet"})
    hyps = store.hypotheses_for(sid)
    assert len(hyps) == 1
    assert hyps[0]["state"] == "proposed"
    assert {e["direction"] for e in hyps[0]["evidence"]} == {"supporting", "missing"}
    store.set_hypothesis_state(hid, "confirmed")
    assert store.hypotheses_for(sid)[0]["state"] == "confirmed"
    store.add_annotation("hypothesis", hid, "verified in sandbox")
    assert store.annotations_for("hypothesis", hid)[0]["body"] == "verified in sandbox"


def test_interrupted_jobs_are_reaped_on_open(tmp_path):
    store = Store(tmp_path / "data")
    jid = store.job_create("static", "sample", 1)
    store.job_update(jid, status="running")
    jid2 = store.job_create("dynamic", "sample", 1)
    store.close()  # process exits with live-looking jobs

    reopened = Store(tmp_path / "data")
    n = reopened.reap_interrupted_jobs()
    assert n == 2
    rows = {j["id"]: j for j in reopened.jobs()}
    assert rows[jid]["status"] == "interrupted"
    assert rows[jid2]["status"] == "interrupted"
    assert rows[jid]["ended_at"] is not None
    assert "exited" in rows[jid]["detail"]
    assert reopened.reap_interrupted_jobs() == 0  # idempotent
    reopened.close()


def test_detect_type_uses_magic_not_name(tmp_path):
    from malhound.samples import detect_type
    a = tmp_path / "x.exe"; a.write_bytes(b"\x7fELF" + b"\0" * 60)
    b = tmp_path / "y.bin"; b.write_bytes(b"MZ" + b"\0" * 60)
    c = tmp_path / "z.exe"; c.write_bytes(b"hello world")
    assert detect_type(a) == "elf"
    assert detect_type(b) == "pe"
    assert detect_type(c) == "unknown"


def test_linear_disassembly_job_survives_non_pe(tmp_path):
    from malhound import cli
    cli_data = tmp_path / "d"
    f = tmp_path / "n.bin"; f.write_bytes(b"\x7fELF" + b"\0" * 60)
    inv = cli.dispatch("create_investigation", {"name": "t", "data_dir": str(cli_data)})["id"]
    sid = cli.dispatch("import_sample", {"investigation_id": inv, "path": str(f), "data_dir": str(cli_data)})["sample_id"]
    out = cli.dispatch("run_disassembly", {"sample_id": sid, "data_dir": str(cli_data)})
    assert out["functions"] == 0 and out["basic_blocks"] == 0
    assert out["limitations"]


def test_utf16_strings_found_at_odd_offsets():
    """MH-012: the scan stepped by 2 and missed strings at odd offsets."""
    from malhound.strings import extract_strings
    wide = "kernel32.dll".encode("utf-16le")
    for pad in (b"\xff\xff", b"\xff\xff\xff"):
        vals = [s.value for s in extract_strings(pad + wide + b"\xff\xff")
                if s.encoding == "utf16le"]
        assert "kernel32.dll" in vals, (len(pad), vals)


def test_rename_and_delete_investigation_actions(tmp_path):
    """C-8: PRD promises create/rename/open/delete; the actions exist."""
    d = str(tmp_path / "data")
    inv = dispatch("create_investigation",
                   {"name": "before", "data_dir": d})["id"]
    out = dispatch("rename_investigation",
                   {"investigation_id": inv, "name": "after",
                    "data_dir": d})
    assert out["ok"]
    names = [i["name"] for i in dispatch("list_investigations",
                                         {"data_dir": d})]
    assert names == ["after"]
    out = dispatch("delete_investigation",
                   {"investigation_id": inv, "data_dir": d})
    assert out["ok"]
    assert dispatch("list_investigations", {"data_dir": d}) == []

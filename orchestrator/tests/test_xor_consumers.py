"""MH-003/MH-004: xor_single_byte returns dicts; every consumer must use
the real shape (both crashed with ValueError before)."""
from malhound.cli import dispatch
from malhound.memanalysis import analyze_memory_dump
from malhound.strdec import xor_recovered_values, xor_single_byte
from tests.test_orchestrator import make_min_pe

PAYLOAD = b"connect http://evil.example.test/gate now"


def _xored(key=0x41):
    return b"\0" * 64 + bytes(b ^ key for b in PAYLOAD) + b"\0" * 64


def test_recovered_values_contract():
    vals = xor_recovered_values(xor_single_byte(_xored()))
    assert any("http://evil.example.test" in v for v in vals)


def test_memory_dump_with_xor_string_completes():
    r = analyze_memory_dump(_xored())
    assert r["xor_recovered"] >= 1


def test_rules_job_completes_on_xor_pe(tmp_path):
    pe = make_min_pe(tmp_path / "x.exe")
    pe.write_bytes(pe.read_bytes() + _xored())
    d = str(tmp_path / "data")
    inv = dispatch("create_investigation", {"name": "t", "data_dir": d})["id"]
    sid = dispatch("import_sample", {"investigation_id": inv,
                                     "path": str(pe), "data_dir": d})["sample_id"]
    dispatch("run_static_analysis", {"sample_id": sid, "data_dir": d})
    r = dispatch("run_rules", {"sample_id": sid, "data_dir": d})
    assert "capabilities" in r and "yara" in r


def test_default_pipeline_says_stack_strings_were_not_attempted(tmp_path):
    """MH-011: an empty stack_strings list read as 'none found'."""
    pe = make_min_pe(tmp_path / "x.exe")
    d = str(tmp_path / "data")
    inv = dispatch("create_investigation", {"name": "t", "data_dir": d})["id"]
    sid = dispatch("import_sample", {"investigation_id": inv, "path": str(pe),
                                     "data_dir": d})["sample_id"]
    dispatch("run_static_analysis", {"sample_id": sid, "data_dir": d})
    f = [x for x in dispatch("get_findings", {"sample_id": sid, "data_dir": d})
         if x["kind"] == "decoded_strings"][-1]["data"]
    assert f["stack_strings"] == []
    assert f["stack_strings_status"] == "not_attempted"
    assert "NOT searched" in f["limitations"]

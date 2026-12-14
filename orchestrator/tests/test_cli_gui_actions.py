"""GUI-facing read/trigger CLI actions."""
import json

import pytest

from malhound import cli
from malhound.db import Store
from malhound.samples import import_sample
from tests.test_orchestrator import make_min_pe, store as _store  # noqa: F401


@pytest.fixture()
def data_env(tmp_path, monkeypatch):
    monkeypatch.setenv("MALHOUND_DATA", str(tmp_path / "data"))
    return tmp_path


def test_list_samples_and_findings(data_env):
    out = cli.dispatch("create_investigation", {"name": "gui"})
    inv = out["id"] if isinstance(out, dict) else out
    pe = make_min_pe(data_env / "s.exe")
    imp = cli.dispatch("import_sample",
                       {"investigation_id": inv, "path": str(pe)})
    sid = imp["sample_id"]
    samples = cli.dispatch("list_samples", {"investigation_id": inv})
    assert len(samples) == 1 and samples[0]["id"] == sid
    cli.dispatch("run_static_analysis", {"sample_id": sid})
    findings = cli.dispatch("get_findings", {"sample_id": sid})
    assert findings
    stage = findings[0]["stage"]
    filtered = cli.dispatch("get_findings",
                            {"sample_id": sid, "stage": stage})
    assert all(f["stage"] == stage for f in filtered)


def test_run_string_decoding_without_disasm_is_honest(data_env):
    inv = cli.dispatch("create_investigation", {"name": "gui"})
    inv = inv["id"] if isinstance(inv, dict) else inv
    pe = make_min_pe(data_env / "s2.exe")
    sid = cli.dispatch("import_sample",
                       {"investigation_id": inv, "path": str(pe)})["sample_id"]
    out = cli.dispatch("run_string_decoding", {"sample_id": sid})
    assert out["xor_recovered"] >= 0
    assert out["stack_recovered"] == 0
    assert "run_disassembly" in out["stack_note"]


def test_run_string_decoding_with_disasm(data_env):
    inv = cli.dispatch("create_investigation", {"name": "gui"})
    inv = inv["id"] if isinstance(inv, dict) else inv
    pe = make_min_pe(data_env / "s3.exe")
    sid = cli.dispatch("import_sample",
                       {"investigation_id": inv, "path": str(pe)})["sample_id"]
    cli.dispatch("run_disassembly", {"sample_id": sid})
    out = cli.dispatch("run_string_decoding", {"sample_id": sid})
    assert out["stack_note"] is None
    findings = cli.dispatch("get_findings",
                            {"sample_id": sid, "stage": "strings"})
    kinds = {f["kind"] for f in findings}
    assert "xor_decode" in kinds and "stack_strings" in kinds


def test_get_cfg_absent_then_present(data_env):
    inv = cli.dispatch("create_investigation", {"name": "gui"})
    inv = inv["id"] if isinstance(inv, dict) else inv
    pe = make_min_pe(data_env / "s4.exe")
    sid = cli.dispatch("import_sample",
                       {"investigation_id": inv, "path": str(pe)})["sample_id"]
    out = cli.dispatch("get_cfg", {"sample_id": sid})
    assert out["available"] is False
    cli.dispatch("run_recursive_disasm", {"sample_id": sid})
    out = cli.dispatch("get_cfg", {"sample_id": sid})
    assert out["available"] is True
    # The viewer receives an index, not the whole graph: blocks, edges and
    # labels for one function come from get_cfg_function.
    assert out["schema"] == 2
    assert "shard" in out
    assert out["counts"]["blocks"] > 0
    assert "blocks" not in out  # no instruction payload in the index
    fn = out["functions"][0]["va"]
    one = cli.dispatch("get_cfg_function",
                       {"sample_id": sid, "function_va": fn})
    assert one["available"] is True
    assert one["va"] == fn
    assert one["blocks"] and "instructions" in one["blocks"][0]
    assert fn in one["labels"]


def test_verify_vm_honest_without_provider(data_env):
    from malhound.cli import dispatch
    out = dispatch("verify_vm", {"vm_name": "win11-analysis"})
    if out["provider_available"]:
        assert "checks" in out or "verified" in out
    else:
        assert out["verified"] is False
        assert "not found" in out["note"]


def test_list_runs_empty_then_recorded(data_env):
    assert cli.dispatch("list_runs", {}) == []
    inv = cli.dispatch("create_investigation", {"name": "dyn"})["id"]
    pe = make_min_pe(data_env / "s.exe")
    sid = cli.dispatch("import_sample",
                       {"investigation_id": inv, "path": str(pe)})["sample_id"]
    # One-shot mode cannot own a run (MH1-DYN-001): it refuses before the
    # isolation gate and records nothing - no fake run row.
    res = cli.dispatch("request_dynamic_run",
                       {"sample_id": sid, "vm_name": "nope-vm"})
    assert res["status"] == "refused"
    assert res["reason"] == "one_shot_cannot_own_run"
    assert cli.dispatch("list_runs", {"sample_id": sid}) == []
    # Serve mode records the run row (here the gate refuses the unknown VM).
    ctx = cli.ServeContext(Store(data_env / "data"))
    res = cli.handle_serve_message(ctx, {
        "action": "request_dynamic_run",
        "payload": {"sample_id": sid, "vm_name": "nope-vm"}})
    runs = cli.dispatch("list_runs", {"sample_id": sid})
    assert len(runs) == 1
    assert runs[0]["status"] in ("refused", "pending", "failed")


def test_preview_report_returns_html(data_env):
    inv = cli.dispatch("create_investigation", {"name": "rep"})["id"]
    out = cli.dispatch("preview_report", {"investigation_id": inv})
    assert "MALHOUND investigation report" in out["html"]
    assert out["path"].endswith(".html")


def test_investigation_overview(data_env):
    inv = cli.dispatch("create_investigation", {"name": "overview"})
    inv = inv["id"] if isinstance(inv, dict) else inv
    pe = make_min_pe(data_env / "ov.exe")
    sid = cli.dispatch("import_sample",
                       {"investigation_id": inv, "path": str(pe)})["sample_id"]
    cli.dispatch("run_static_analysis", {"sample_id": sid})
    out = cli.dispatch("investigation_overview", {"investigation_id": inv})
    assert out["investigation"]["id"] == inv
    assert len(out["samples"]) == 1
    smp = out["samples"][0]
    assert smp["identity"]["id"] == sid
    assert smp["identity"]["sha256"]
    assert "structure" in smp["finding_counts"]
    # honest gaps: static ran but disasm/correlation/dynamic never did
    joined = " ".join(smp["gaps"])
    assert "disasm" in joined and "dynamic analysis: never run" in joined
    assert smp["run_count"] == 0
    assert isinstance(out["jobs"], list)


def test_investigation_overview_unknown_investigation(data_env):
    out = cli.dispatch("investigation_overview", {"investigation_id": 4242})
    assert "error" in out


def test_list_annotations(data_env):
    inv = cli.dispatch("create_investigation", {"name": "ann"})
    inv = inv["id"] if isinstance(inv, dict) else inv
    pe = make_min_pe(data_env / "a.exe")
    sid = cli.dispatch("import_sample",
                       {"investigation_id": inv, "path": str(pe)})["sample_id"]
    cli.dispatch("add_annotation",
                 {"target_type": "sample", "target_id": sid,
                  "body": "packed .rsrc, watch for self-extraction"})
    out = cli.dispatch("list_annotations",
                       {"target_type": "sample", "target_id": sid})
    assert len(out) == 1
    assert "self-extraction" in out[0]["body"]
    assert cli.dispatch("list_annotations",
                        {"target_type": "finding", "target_id": 1}) == []

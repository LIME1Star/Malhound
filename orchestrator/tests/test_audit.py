"""Claims audit: coverage and provenance per sample."""
from malhound.audit import audit_investigation
from malhound.db import Store
from malhound.samples import import_sample
from tests.test_orchestrator import make_min_pe


def test_audit_reports_coverage_and_provenance(tmp_path):
    store = Store(tmp_path / "data")
    inv = store.create_investigation("a")
    sid = import_sample(store, inv, make_min_pe(tmp_path / "x.exe"))
    store.add_finding(sid, "structure", "pe_structure", {"status": "ok"})
    store.add_finding(sid, "strings", "string_table", {"count": 5})
    store.add_finding(sid, "dynamic", "runtime_iocs", {"iocs": {}})
    hid = store.add_hypothesis(sid, kind="k", explanation="e",
                               source="static", confidence="low",
                               confidence_basis="b")
    store.set_hypothesis_state(hid, "confirmed")
    store.add_annotation("sample", sid, "note")
    out = audit_investigation(store, inv)
    sm = out["samples"][0]
    cov = {c["stage"]: c["state"] for c in sm["coverage"]}
    assert cov["structure"] == "present"
    assert cov["strings"] == "present"
    assert cov["iocs"] == "missing"  # never ran: missing, not assumed
    assert sm["dynamic_evidence"] == "never_run"
    assert sm["claims"]["tool_runtime_findings"] == 1
    assert sm["claims"]["analyst_annotations"] == 1
    assert sm["hypotheses_by_state"] == {"confirmed": 1}
    assert 0 < sm["coverage_ratio"] < 1
    store.close()


def test_audit_declined_stage_is_not_coverage(tmp_path):
    store = Store(tmp_path / "data")
    inv = store.create_investigation("a")
    f = tmp_path / "blob.bin"
    f.write_bytes(b"MZ" + b"\x00" * 64)
    sid = import_sample(store, inv, f)
    store.set_sample_status(sid, "static_failed_not_pe")
    store.add_finding(sid, "structure", "unsupported_file", {})
    store.add_finding(sid, "disasm", "disassembly_summary",
                      {"functions": [], "limitations": ["x"]})
    out = audit_investigation(store, inv)
    sm = out["samples"][0]
    cov = {c["stage"]: c["state"] for c in sm["coverage"]}
    assert cov["structure"] == "ran_declined"
    assert cov["disasm"] == "ran_declined"
    assert cov["strings"] == "missing"
    assert sm["coverage_ratio"] == 0.0  # nothing real was produced
    store.close()


def test_audit_elf_uses_elf_stages_and_flags_unsupported(tmp_path):
    from tests.test_elf import make_elf32_arm
    import threading
    from malhound.analysis.static_analysis import run_static_analysis
    from malhound.jobs import JobContext
    store = Store(tmp_path / "data")
    inv = store.create_investigation("a")
    f = tmp_path / "a.elf"
    f.write_bytes(make_elf32_arm())
    sid = import_sample(store, inv, f)
    ctx = JobContext(store, store.job_create("static", "sample", sid),
                     threading.Event())
    run_static_analysis(store, ctx, sid)
    sm = audit_investigation(store, inv)["samples"][0]
    assert sm["file_type"] == "elf"
    cov = {c["stage"]: c["state"] for c in sm["coverage"]}
    assert cov["structure"] == "present" and cov["strings"] == "present"
    assert cov["disasm"] == "missing"          # not run yet, not assumed
    assert cov["rules"] == "present"
    assert cov["pseudoc"] == "experimental_for_type"
    pseudo = [c for c in sm["coverage"] if c["stage"] == "pseudoc"][0]
    assert pseudo["note"].startswith("Lifts the linear listing")
    assert sm["experimental_stage_count"] == 1
    # An experimental stage is neither scored as present nor counted as a
    # gap the sample caused.
    assert 0 < sm["coverage_ratio"] < 1
    store.close()


def test_audit_failed_or_refused_run_is_not_dynamic_evidence(tmp_path):
    store = Store(tmp_path / "data")
    inv = store.create_investigation("a")
    sid = import_sample(store, inv, make_min_pe(tmp_path / "x.exe"))
    store.restore_run(sid, {"vm_profile": "p", "status": "refused"})
    store.restore_run(sid, {"vm_profile": "p", "status": "failed"})
    sm = audit_investigation(store, inv)["samples"][0]
    assert sm["dynamic_evidence"] == "attempted_no_completion"
    assert sm["run_states"] == {"refused": 1, "failed": 1}
    store.restore_run(sid, {"vm_profile": "p", "status": "completed"})
    sm = audit_investigation(store, inv)["samples"][0]
    assert sm["dynamic_evidence"] == "present"
    store.close()


def test_audit_static_and_correlation_runs_are_not_dynamic_evidence(tmp_path):
    """Regression: completed static/correlation runs used to report
    dynamic_evidence 'present' (the query did not filter on kind)."""
    store = Store(tmp_path / "data")
    inv = store.create_investigation("a")
    sid = import_sample(store, inv, make_min_pe(tmp_path / "x.exe"))
    for kind in ("static", "correlation"):
        rid = store.begin_run(sid, kind)
        store.end_run(rid, "completed")
    sm = audit_investigation(store, inv)["samples"][0]
    assert sm["dynamic_evidence"] == "never_run"
    assert sm["run_states"] == {}
    store.close()


def test_audit_unknown_investigation_raises(tmp_path):
    import pytest
    store = Store(tmp_path / "data")
    with pytest.raises(KeyError):
        audit_investigation(store, 999)
    store.close()


def test_empty_cfg_does_not_count_as_disassembly(tmp_path):
    """F5: a cfg_summary finding is written even for a declined or empty
    CFG. Only real coverage means the disassembler produced results."""
    store = Store(tmp_path / "data")
    inv = store.create_investigation("a")
    sid = import_sample(store, inv, make_min_pe(tmp_path / "x.exe"))
    store.add_finding(sid, "structure", "pe_structure", {"status": "ok"})
    store.add_finding(sid, "disasm", "cfg_summary", {
        "coverage": {"executable_bytes": 0, "reached_bytes": 0,
                     "reached_fraction": 0.0}})
    cov = {c["stage"]: c["state"]
           for c in audit_investigation(store, inv)["samples"][0]["coverage"]}
    assert cov["disasm"] == "ran_declined"


def test_graph_label_stage_is_reported(tmp_path):
    store = Store(tmp_path / "data")
    inv = store.create_investigation("a")
    sid = import_sample(store, inv, make_min_pe(tmp_path / "x.exe"))
    store.add_finding(sid, "structure", "pe_structure", {"status": "ok"})
    store.add_finding(sid, "disasm", "cfg_summary", {
        "coverage": {"executable_bytes": 100, "reached_bytes": 50,
                     "reached_fraction": 0.5}})
    store.add_finding(sid, "disasm", "graph_labels", {
        "available": False, "error": "graph labels unavailable: boom"})
    cov = {c["stage"]: c["state"]
           for c in audit_investigation(store, inv)["samples"][0]["coverage"]}
    assert cov["disasm"] == "present"
    assert cov["graph_labels"] == "ran_declined"  # visible, not absent

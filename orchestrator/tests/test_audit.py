"""Claims audit: coverage and provenance per sample."""
from malhound.audit import audit_investigation
from malhound.db import Store
from malhound.samples import import_sample
from tests.test_orchestrator import make_min_pe


def test_audit_reports_coverage_and_provenance(tmp_path):
    store = Store(tmp_path / "data")
    inv = store.create_investigation("a")
    sid = import_sample(store, inv, make_min_pe(tmp_path / "x.exe"))
    store.add_finding(sid, "structure", "pe_parse_status", {"status": "ok"})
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


def test_audit_marks_non_pe_not_applicable(tmp_path):
    store = Store(tmp_path / "data")
    inv = store.create_investigation("a")
    f = tmp_path / "blob.bin"
    f.write_bytes(b"\x00" * 64)
    sid = import_sample(store, inv, f)
    store.set_sample_status(sid, "static_failed_not_pe")
    store.add_finding(sid, "structure", "unsupported_file", {})
    out = audit_investigation(store, inv)
    cov = {c["stage"]: c["state"] for c in out["samples"][0]["coverage"]}
    assert cov["structure"] == "present"
    assert cov["strings"] == "not_applicable_not_pe"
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


def test_audit_unknown_investigation_raises(tmp_path):
    import pytest
    store = Store(tmp_path / "data")
    with pytest.raises(KeyError):
        audit_investigation(store, 999)
    store.close()

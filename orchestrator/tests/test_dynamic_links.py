"""Static-to-dynamic link tests."""
import json
import time

import pytest

from malhound.correlation.dynamic_links import link_run_evidence
from malhound.db import Store
from malhound.samples import import_sample
from tests.test_orchestrator import make_min_pe


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "data")
    yield s
    s.close()


def _run(store, sid):
    cur = store.db.execute(
        "INSERT INTO analysis_runs (sample_id, vm_profile, status)"
        " VALUES (?, 'vm', 'stopped')", (sid,))
    store.db.commit()
    return cur.lastrowid


def _event(store, run_id, category, operation, args, status="collected"):
    store.add_runtime_event(run_id, {
        "ts": time.time(), "process": "s.exe", "thread": None,
        "category": category, "operation": operation,
        "args": json.dumps(args), "result": None,
        "source": "frida", "status": status})


def test_link_records_cooccurrence(store, tmp_path):
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    store.add_finding(sid, "strings", "xor_decode",
                      {"recovered": [{"value": "C:\\evil\\dropped.exe"}]})
    rid = _run(store, sid)
    _event(store, rid, "file", "WriteFile",
           {"path": "C:\\evil\\dropped.exe"})
    links = link_run_evidence(store, rid)
    assert len(links) == 1
    fnd = [f for f in store.findings_for(sid, "correlation")
           if f["kind"] == "static_dynamic_link"]
    assert len(fnd) == 1
    d = fnd[0]["data"]
    assert d["value"] == "C:\\evil\\dropped.exe"
    assert "co-occurrence only" in d["meaning"]


def test_no_match_means_no_links(store, tmp_path):
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    store.add_finding(sid, "strings", "xor_decode",
                      {"recovered": [{"value": "unrelated-string"}]})
    rid = _run(store, sid)
    _event(store, rid, "network", "connect", {"ip": "203.0.113.44"})
    assert link_run_evidence(store, rid) == []


def test_partial_events_never_link(store, tmp_path):
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    store.add_finding(sid, "strings", "xor_decode",
                      {"recovered": [{"value": "10.0.0.9"}]})
    rid = _run(store, sid)
    _event(store, rid, "network", "connect", {"ip": "10.0.0.9"},
           status="partial")
    assert link_run_evidence(store, rid) == []


def test_unknown_run_raises(store):
    with pytest.raises(KeyError):
        link_run_evidence(store, 999)

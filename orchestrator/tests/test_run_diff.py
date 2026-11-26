"""Multi-run differential tests (P8)."""
import pytest

from malhound.db import Store
from malhound.correlation.run_diff import diff_runs
from malhound.samples import import_sample
from tests.test_orchestrator import make_min_pe


@pytest.fixture()
def two_runs(tmp_path):
    store = Store(tmp_path / "data")
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    ra = store.db.execute(
        "INSERT INTO analysis_runs (sample_id, vm_profile, status)"
        " VALUES (?, 'vm', 'stopped')", (sid,)).lastrowid
    rb = store.db.execute(
        "INSERT INTO analysis_runs (sample_id, vm_profile, status)"
        " VALUES (?, 'vm', 'stopped')", (sid,)).lastrowid
    store.db.commit()
    yield store, sid, ra, rb
    store.close()


def _ev(store, rid, cat, op, args=None):
    store.add_runtime_event(rid, {
        "ts": 1.0, "category": cat, "operation": op,
        "args": args or "{}", "source": "frida"})


def test_diff_common_and_unique_behaviors(two_runs):
    store, sid, ra, rb = two_runs
    _ev(store, ra, "process", "CreateProcessW", '{"cmd": "a.exe"}')
    _ev(store, ra, "network", "connect", '{"dest": "1.2.3.4"}')
    _ev(store, rb, "process", "CreateProcessW", '{"cmd": "b.exe"}')
    _ev(store, rb, "file", "WriteFile")
    out = diff_runs(store, ra, rb)
    assert out["same_sample"] is True
    assert out["events_a"] == 2 and out["events_b"] == 2
    common = [(e["category"], e["operation"]) for e in out["common"]]
    assert common == [("process", "CreateProcessW")]
    only_a = [(e["category"], e["operation"]) for e in out["only_a"]]
    only_b = [(e["category"], e["operation"]) for e in out["only_b"]]
    assert only_a == [("network", "connect")]
    assert only_b == [("file", "WriteFile")]
    # argument diff for the common operation
    assert len(out["arg_diffs"]) == 1
    d = out["arg_diffs"][0]
    assert d["args_only_a"] == ['{"cmd": "a.exe"}']
    assert d["args_only_b"] == ['{"cmd": "b.exe"}']
    # limitations keep the diff descriptive, never a verdict
    assert any("not proof" in l for l in out["limitations"])
    # recorded as a finding on the sample, once per run
    fnd = [f for f in store.findings_for(sid, "dynamic")
           if f["kind"] == "run_diff"]
    assert len(fnd) == 2
    assert {f["data"]["recorded_for_run"] for f in fnd} == {ra, rb}


def test_diff_identical_runs_has_no_diffs(two_runs):
    store, sid, ra, rb = two_runs
    for rid in (ra, rb):
        _ev(store, rid, "file", "CreateFileW", '{"path": "c:\\\\t"}')
    out = diff_runs(store, ra, rb)
    assert out["only_a"] == [] and out["only_b"] == []
    assert out["arg_diffs"] == []


def test_diff_missing_run_raises(two_runs):
    store, sid, ra, rb = two_runs
    with pytest.raises(KeyError):
        diff_runs(store, ra, 99999)


def test_diff_runs_cli_action(two_runs, monkeypatch):
    store, sid, ra, rb = two_runs
    _ev(store, ra, "process", "CreateProcessW")
    monkeypatch.setenv("MALHOUND_DATA", str(store.root))
    from malhound.cli import dispatch
    out = dispatch("diff_runs", {"run_id_a": ra, "run_id_b": rb})
    assert out["run_a"] == ra and out["run_b"] == rb
    assert out["events_a"] == 1 and out["events_b"] == 0

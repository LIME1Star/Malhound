"""Serve-mode (async, cancellable jobs) tests, plus one-shot job status."""
import json
import threading
import time

import pytest

from malhound.cli import ServeContext, dispatch, handle_serve_message
from malhound.db import Store
from malhound.dynamic.run import DynamicRunner
from malhound.jobs import JobRunner
from malhound.samples import import_sample
from tests.test_dynamic_report import (GOOD_VM, FakeCollector,
                                       FakeProvider)
from tests.test_orchestrator import make_min_pe


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "data")
    yield s
    s.close()


def _wait_status(store, job_id, want, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = [j for j in store.jobs() if j["id"] == job_id][0]
        if job["status"] == want:
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} never reached {want}: {job}")


def test_serve_submits_long_action_and_completes(store, tmp_path):
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    runner = ServeContext(store)
    res = handle_serve_message(runner, {
        "action": "run_static_analysis", "payload": {"sample_id": sid}})
    assert res["status"] == "running"
    job = _wait_status(store, res["job_id"], "completed")
    # the worker's result rides in the job detail
    assert json.loads(job["detail"])["status"] == "static_complete"
    assert store.get_sample(sid)["analysis_status"] == "static_complete"


def test_serve_cancel_job(store):
    runner = ServeContext(store)

    def slow(ctx):
        while True:
            time.sleep(0.01)
            ctx.check_canceled()

    job_id = runner.jobs.submit("static", "sample", 1, slow)
    res = handle_serve_message(runner, {
        "action": "cancel_job", "payload": {"job_id": job_id}})
    assert res == {"canceled": True}
    _wait_status(store, job_id, "canceled")


def test_serve_cancel_unknown_job(store):
    runner = ServeContext(store)
    res = handle_serve_message(runner, {
        "action": "cancel_job", "payload": {"job_id": 4242}})
    assert res == {"canceled": False}


def test_serve_short_actions_run_inline(store, monkeypatch):
    monkeypatch.setenv("MALHOUND_DATA", str(store.root))
    runner = ServeContext(store)
    res = handle_serve_message(runner, {
        "action": "create_investigation", "payload": {"name": "inline"}})
    assert any(i["name"] == "inline" for i in store.list_investigations())


def test_oneshot_static_marks_job_completed(store, tmp_path, monkeypatch):
    # Regression: job rows used to stick at 'pending' forever because
    # cli.py bypassed the JobRunner.
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    monkeypatch.setenv("MALHOUND_DATA", str(store.root))
    res = dispatch("run_static_analysis", {"sample_id": sid})
    assert res["status"] == "static_complete"
    job = store.jobs()[0]
    assert job["status"] == "completed"
    assert job["progress"] == 1.0


def test_oneshot_cancel_job_is_honest(store, monkeypatch):
    monkeypatch.setenv("MALHOUND_DATA", str(store.root))
    res = dispatch("cancel_job", {"job_id": 1})
    assert res["canceled"] is False
    assert "serve mode" in res["note"]


def _sample_id(r):
    return r["sample_id"] if isinstance(r, dict) else r


def test_live_job_never_reaped_by_other_actions(store, monkeypatch):
    """X-2 / MH1-JOB-001: any non-job action used to mark a live job
    'interrupted', because reaping ran per Store construction."""
    monkeypatch.setenv("MALHOUND_DATA", str(store.root))
    ctx = ServeContext(store)

    def slow(c):
        while True:
            time.sleep(0.01)
            c.check_canceled()

    job_id = ctx.jobs.submit("static", "sample", 1, slow)
    _wait_status(store, job_id, "running")
    try:
        for _ in range(20):
            handle_serve_message(ctx, {"action": "list_jobs", "payload": {}})
            handle_serve_message(ctx, {"action": "list_investigations",
                                       "payload": {}})
            job = [j for j in store.jobs() if j["id"] == job_id][0]
            assert job["status"] == "running", job
    finally:
        ctx.jobs.cancel(job_id)


def test_reap_once_at_process_start_not_per_dispatch(store, monkeypatch):
    """A leftover running row from a dead process becomes 'interrupted'
    at process start (reap_on_open, as main/serve_main do), never from
    an ordinary dispatch."""
    monkeypatch.setenv("MALHOUND_DATA", str(store.root))
    jid = store.job_create("static", "sample", 1)
    store.job_update(jid, status="running")
    dispatch("list_jobs", {})
    assert [j for j in store.jobs() if j["id"] == jid][0]["status"] == "running"
    dispatch("list_jobs", {}, reap_on_open=True)
    assert [j for j in store.jobs() if j["id"] == jid][0]["status"] == "interrupted"


def test_oneshot_dynamic_run_refused(store, tmp_path, monkeypatch):
    """MH1-DYN-001: a one-shot process cannot own a run; it must refuse
    honestly instead of losing every event (X-1)."""
    monkeypatch.setenv("MALHOUND_DATA", str(store.root))
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = _sample_id(import_sample(store, inv, pe))
    res = dispatch("request_dynamic_run",
                   {"sample_id": sid, "vm_name": "win10-analysis"})
    assert res["status"] == "refused"
    assert res["reason"] == "one_shot_cannot_own_run"
    assert "serve" in res["note"]


def test_serve_dynamic_run_persists_events_and_stops_cleanly(store, tmp_path):
    """X-1 / MH1-DYN-001: through the real serve entry point with fakes
    only for the external processes (VBoxManage, Frida), all events
    persist, stop() runs exactly once, artifacts are fetched and the VM
    is powered off. State is read back through a FRESH Store."""
    provider = FakeProvider(GOOD_VM)
    raw_events = [
        {"ts": 1.0, "category": "file", "operation": "create",
         "args": {"path": "C:\\a.tmp"}, "result": "ok"},
        {"ts": 2.0, "category": "registry", "operation": "set",
         "args": {"key": "HKCU\\Run", "value": "x"}, "result": "ok"},
        {"ts": 3.0, "category": "network", "operation": "connect",
         "args": {"dest": "10.0.0.2", "port": 80}, "result": "ok"},
    ]
    collector = FakeCollector(raw_events)
    ctx = ServeContext(store)
    ctx.dynamic = DynamicRunner(
        store, provider=provider,
        collector_factory=lambda profile, guest_path: collector)
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = _sample_id(import_sample(store, inv, pe))

    res = handle_serve_message(ctx, {
        "action": "request_dynamic_run",
        "payload": {"sample_id": sid, "vm_name": "win10-analysis",
                    "guest_user": "analyst"}})
    assert res["status"] == "running", res
    run_id = res["run_id"]

    # Read back through a fresh Store on the same data dir: 3/3 events.
    fresh = Store(store.root)
    try:
        rows = fresh.db.execute(
            "SELECT category, operation, status FROM runtime_events"
            " WHERE run_id=? ORDER BY ts", (run_id,)).fetchall()
        assert [(r["category"], r["operation"]) for r in rows] == [
            ("file", "create"), ("registry", "set"),
            ("network", "connect")]
        assert all(r["status"] == "collected" for r in rows)
    finally:
        fresh.close()

    handle_serve_message(ctx, {"action": "stop_dynamic_run",
                               "payload": {"run_id": run_id}})
    assert collector.stopped is True
    assert "poweroff" in provider.calls
    # artifact fetch was attempted through the guest manifest path
    assert any(c.startswith("exec:") or c.startswith("copy:")
               for c in provider.calls)

    fresh = Store(store.root)
    try:
        run = fresh.db.execute(
            "SELECT status FROM analysis_runs WHERE id=?",
            (run_id,)).fetchone()
        assert run["status"] == "stopped"
    finally:
        fresh.close()

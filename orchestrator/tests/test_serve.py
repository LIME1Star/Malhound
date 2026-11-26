"""Serve-mode (async, cancellable jobs) tests, plus one-shot job status."""
import json
import threading
import time

import pytest

from malhound.cli import dispatch, handle_serve_message
from malhound.db import Store
from malhound.jobs import JobRunner
from malhound.samples import import_sample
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
    runner = JobRunner(store)
    res = handle_serve_message(runner, {
        "action": "run_static_analysis", "payload": {"sample_id": sid}})
    assert res["status"] == "running"
    job = _wait_status(store, res["job_id"], "completed")
    # the worker's result rides in the job detail
    assert json.loads(job["detail"])["status"] == "static_complete"
    assert store.get_sample(sid)["analysis_status"] == "static_complete"


def test_serve_cancel_job(store):
    runner = JobRunner(store)

    def slow(ctx):
        while True:
            time.sleep(0.01)
            ctx.check_canceled()

    job_id = runner.submit("static", "sample", 1, slow)
    res = handle_serve_message(runner, {
        "action": "cancel_job", "payload": {"job_id": job_id}})
    assert res == {"canceled": True}
    _wait_status(store, job_id, "canceled")


def test_serve_cancel_unknown_job(store):
    runner = JobRunner(store)
    res = handle_serve_message(runner, {
        "action": "cancel_job", "payload": {"job_id": 4242}})
    assert res == {"canceled": False}


def test_serve_short_actions_run_inline(store, monkeypatch):
    monkeypatch.setenv("MALHOUND_DATA", str(store.root))
    runner = JobRunner(store)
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

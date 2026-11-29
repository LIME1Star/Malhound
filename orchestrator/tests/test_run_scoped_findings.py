"""MH1-STA-003: findings belong to analysis runs; re-analysis supersedes
instead of duplicating; history keeps every run."""
from __future__ import annotations

import sqlite3
import threading

import pytest

from malhound.cli import dispatch
from malhound.db import SCHEMA_VERSION, Store
from tests.test_orchestrator import make_min_pe


@pytest.fixture()
def data(tmp_path):
    d = str(tmp_path / "data")
    inv = dispatch("create_investigation",
                   {"name": "inv", "data_dir": d})["id"]
    pe = make_min_pe(tmp_path / "a.exe")
    sid = dispatch("import_sample",
                   {"investigation_id": inv, "path": str(pe),
                    "data_dir": d})["sample_id"]
    return d, sid


def _run_static(d, sid):
    return dispatch("run_static_analysis",
                    {"sample_id": sid, "data_dir": d})


def test_reanalysis_keeps_visible_set_stable(data):
    d, sid = data
    _run_static(d, sid)
    first = dispatch("get_findings", {"sample_id": sid, "data_dir": d})
    _run_static(d, sid)
    second = dispatch("get_findings", {"sample_id": sid, "data_dir": d})
    # X-9: 8 -> 16 before; now the visible set is stable.
    assert len(second) == len(first)
    assert [f["kind"] for f in second] == [f["kind"] for f in first]
    # History keeps both runs; all older findings survive as superseded.
    runs = dispatch("get_runs",
                    {"sample_id": sid, "kind": "static", "data_dir": d})
    assert len(runs) == 2
    assert all(r["status"] == "completed" for r in runs)
    everything = dispatch("get_findings",
                          {"sample_id": sid, "include_superseded": True,
                           "data_dir": d})
    assert len(everything) == 2 * len(first)
    assert sum(1 for f in everything if f["superseded"]) == len(first)
    # Visible rows all belong to the newer run.
    assert {f["run_id"] for f in second} == {runs[-1]["id"]}


def test_runless_findings_stay_visible(data):
    d, sid = data
    store = Store(d)
    store.add_finding(sid, "correlation", "cross_sample_compare", {"n": 1})
    store.close()
    _run_static(d, sid)
    visible = dispatch("get_findings", {"sample_id": sid, "data_dir": d})
    assert any(f["kind"] == "cross_sample_compare" for f in visible)


def test_failed_run_marked_failed_and_partials_visible(data, monkeypatch):
    d, sid = data
    import malhound.analysis.static_analysis as sa

    def boom(data):
        raise RuntimeError("strings exploded")
    # Fail at the strings stage: structure/import findings are already
    # written, so the failed run holds partial results.
    monkeypatch.setattr(sa, "extract_strings", boom)
    with pytest.raises(RuntimeError):
        _run_static(d, sid)
    runs = dispatch("get_runs",
                    {"sample_id": sid, "kind": "static", "data_dir": d})
    assert [r["status"] for r in runs] == ["failed"]
    # The failed run's partial findings stay visible: no completed run
    # covers their stage, and hiding them would erase the failure trail.
    visible = dispatch("get_findings", {"sample_id": sid, "data_dir": d})
    assert any(f["stage"] == "structure" for f in visible)


def test_failed_then_completed_run_supersedes_partials(data, monkeypatch):
    d, sid = data
    import malhound.analysis.static_analysis as sa
    real = sa.extract_strings
    monkeypatch.setattr(sa, "extract_strings",
                        lambda data: (_ for _ in ()).throw(RuntimeError("x")))
    with pytest.raises(RuntimeError):
        _run_static(d, sid)
    monkeypatch.setattr(sa, "extract_strings", real)
    _run_static(d, sid)
    visible = dispatch("get_findings", {"sample_id": sid, "data_dir": d})
    runs = dispatch("get_runs",
                    {"sample_id": sid, "kind": "static", "data_dir": d})
    assert {f["run_id"] for f in visible} == {runs[-1]["id"]}


def test_concurrent_runs_do_not_swap_run_ids(tmp_path):
    store = Store(tmp_path / "data")
    inv = store.create_investigation("inv")
    sid = store.add_sample(
        inv, sha256="e" * 64, md5="e" * 32, sha1="e" * 40, size=1,
        file_name="a.exe", stored_path="/nonexistent", detected_type="pe")
    other = store.add_sample(
        1, sha256="f" * 64, md5="f" * 32, sha1="f" * 40, size=1,
        file_name="b.exe", stored_path="/nonexistent", detected_type="pe")
    r1 = store.begin_run(sid, "static")
    barrier = threading.Barrier(2)

    def second_run():
        r2 = store.begin_run(other, "static")
        barrier.wait(timeout=5)
        store.add_finding(other, "structure", "pe_parse_status",
                          {"status": "completed"})
        store.end_run(r2, "completed")
        return r2

    t = threading.Thread(target=second_run)
    t.start()
    barrier.wait(timeout=5)
    store.add_finding(sid, "structure", "pe_parse_status",
                      {"status": "completed"})
    store.end_run(r1, "completed")
    t.join(timeout=5)
    mine = store.findings_for(sid)
    assert {f["run_id"] for f in mine} == {r1}
    theirs = store.findings_for(other)
    assert {f["run_id"] for f in theirs} != {r1}
    store.close()


V1_FINDINGS = """
CREATE TABLE findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_id INTEGER NOT NULL REFERENCES samples(id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    kind TEXT NOT NULL,
    data TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""


def test_v1_database_migrates_and_preserves_findings(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    db = sqlite3.connect(root / "malhound.db")
    db.executescript("""
        CREATE TABLE investigations (id INTEGER PRIMARY KEY, name TEXT,
                                     created_at REAL, status TEXT, notes TEXT);
        CREATE TABLE samples (id INTEGER PRIMARY KEY,
                              investigation_id INTEGER, sha256 TEXT,
                              md5 TEXT, sha1 TEXT, size INTEGER,
                              file_name TEXT, stored_path TEXT,
                              imported_at REAL, detected_type TEXT,
                              analysis_status TEXT);
        CREATE TABLE analysis_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sample_id INTEGER NOT NULL, vm_profile TEXT NOT NULL,
            started_at REAL, ended_at REAL, status TEXT NOT NULL,
            isolation_report TEXT NOT NULL, limitations TEXT NOT NULL);
        CREATE TABLE hypotheses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sample_id INTEGER NOT NULL, kind TEXT NOT NULL,
            explanation TEXT NOT NULL, source TEXT NOT NULL,
            confidence TEXT NOT NULL, confidence_basis TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'proposed',
            created_at REAL NOT NULL);
    """ + V1_FINDINGS)
    db.execute("INSERT INTO investigations VALUES (1, 'i', 1, 'open', '')")
    db.execute("INSERT INTO samples VALUES (1, 1, 'a', 'b', 'c', 1, 'f',"
               " '/x', 1, 'pe', 'imported')")
    db.execute("INSERT INTO findings (sample_id, stage, kind, data,"
               " created_at) VALUES (1, 'structure', 'pe_parse_status',"
               " '{}', 1)")
    db.execute("PRAGMA user_version=1")
    db.commit()
    db.close()

    store = Store(root)
    assert int(store.db.execute("PRAGMA user_version").fetchone()[0]) \
        == SCHEMA_VERSION
    rows = store.findings_for(1, include_superseded=True)
    assert len(rows) == 1 and rows[0]["kind"] == "pe_parse_status"
    assert rows[0]["run_id"] is None  # legacy finding, stays visible
    assert rows[0]["superseded"] is False
    cols = {r[1] for r in store.db.execute("PRAGMA table_info(analysis_runs)")}
    assert "kind" in cols
    assert (root / "malhound.db.backup-v1").exists()
    visible = store.findings_for(1)
    assert len(visible) == 1
    store.close()

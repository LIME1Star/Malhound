"""MH1-STA-004: six-state stage vocabulary, recorded on the run and
distinguishable in the DB, the JSON report and the HTML report."""
from __future__ import annotations

import pytest

from malhound.cli import dispatch
from malhound.db import STAGE_STATES, Store
from malhound.report.report import build_report_data, render_html
from tests.test_orchestrator import make_min_pe


@pytest.fixture()
def analyzed(tmp_path):
    d = str(tmp_path / "data")
    inv = dispatch("create_investigation",
                   {"name": "inv", "data_dir": d})["id"]
    pe = make_min_pe(tmp_path / "a.exe")
    sid = dispatch("import_sample",
                   {"investigation_id": inv, "path": str(pe),
                    "data_dir": d})["sample_id"]
    dispatch("run_static_analysis", {"sample_id": sid, "data_dir": d})
    return tmp_path, d, inv, sid


def test_store_rejects_unknown_status(tmp_path):
    store = Store(tmp_path / "data")
    inv = store.create_investigation("i")
    sid = store.add_sample(inv, sha256="a" * 64, md5="a" * 32,
                           sha1="a" * 40, size=1, file_name="f",
                           stored_path="/x", detected_type="pe")
    rid = store.begin_run(sid, "static")
    for state in STAGE_STATES:
        store.set_stage_status(rid, "structure", state)
        assert store.stage_statuses(rid)["structure"]["status"] == state
    with pytest.raises(ValueError, match="unknown stage status"):
        store.set_stage_status(rid, "structure", "ok")
    store.end_run(rid, "completed")
    store.close()


def test_completed_run_records_distinguishable_states(analyzed):
    _, d, inv, sid = analyzed
    store = Store(d)
    run_id, statuses = store.latest_static_stage_statuses(sid)
    store.close()
    assert run_id is not None
    # The min-PE fixture has no exports: completed_empty, not failed and
    # not "no results".
    assert statuses["exports"]["status"] == "completed_empty"
    assert statuses["structure"]["status"] == "completed"
    assert statuses["entropy"]["status"] == "completed"
    assert statuses["decode"]["status"] in ("completed", "completed_empty")
    # Every recorded state is in the vocabulary.
    assert {v["status"] for v in statuses.values()} <= set(STAGE_STATES)


def test_failed_stage_is_failed_not_empty(analyzed, monkeypatch):
    tmp_path, d, inv, sid = analyzed
    import malhound.analysis.static_analysis as sa
    monkeypatch.setattr(
        sa, "extract_strings",
        lambda data: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        dispatch("run_static_analysis", {"sample_id": sid, "data_dir": d})
    store = Store(d)
    _, statuses = store.latest_static_stage_statuses(sid)
    store.close()
    assert statuses["strings"]["status"] == "failed"
    assert statuses["entropy"]["status"] == "not_run"
    assert statuses["structure"]["status"] == "completed"


def test_skipped_states_for_non_pe(analyzed):
    tmp_path, d, inv, sid = analyzed
    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"\xde\xad\xbe\xef" * 64)
    sid2 = dispatch("import_sample",
                    {"investigation_id": inv, "path": str(blob),
                     "data_dir": d})["sample_id"]
    dispatch("run_static_analysis", {"sample_id": sid2, "data_dir": d})
    store = Store(d)
    _, statuses = store.latest_static_stage_statuses(sid2)
    store.close()
    # The generic pipeline ran; PE stages are skipped with a reason.
    assert statuses
    assert {v["status"] for v in statuses.values()} == {"skipped"}
    assert all(v["detail"] for v in statuses.values())


def test_report_shows_stage_outcomes(analyzed):
    tmp_path, d, inv, sid = analyzed
    store = Store(d)
    data = build_report_data(store, inv)
    smp = data["samples"][0]
    assert smp["static_stage_status"]["exports"]["status"] == "completed_empty"
    # completed_empty is not reported as a gap
    assert not any("exports" in line for line in smp["failed_or_unavailable_stages"])
    dest = tmp_path / "r.html"
    render_html(store, inv, str(dest))
    html = dest.read_text(encoding="utf-8")
    store.close()
    assert "completed_empty" in html
    assert "exports" in html


def test_json_report_includes_stage_outcomes(analyzed):
    tmp_path, d, inv, sid = analyzed
    dest = tmp_path / "r.json"
    dispatch("export_report",
             {"investigation_id": inv, "dest": str(dest), "format": "json",
              "data_dir": d})
    import json
    doc = json.loads(dest.read_text(encoding="utf-8"))
    smp = doc["samples"][0]
    assert smp["static_stage_status"]["structure"]["status"] == "completed"


def test_overview_gaps_use_stage_vocabulary(analyzed):
    tmp_path, d, inv, sid = analyzed
    out = dispatch("investigation_overview",
                   {"investigation_id": inv, "data_dir": d})
    gaps = " ".join(out["samples"][0]["gaps"])
    assert "exports" not in gaps  # completed_empty is not a gap

"""Portable project files (M5): export, import, nothing lost."""
from malhound.db import Store
from malhound.project import export_project, import_project
from malhound.samples import import_sample, sample_bytes
from tests.test_orchestrator import make_min_pe


def _filled_store(tmp_path):
    store = Store(tmp_path / "data")
    inv = store.create_investigation("case-1")
    sid = import_sample(store, inv, make_min_pe(tmp_path / "a.exe"))
    store.add_finding(sid, "iocs", "static_iocs",
                      {"iocs": {"urls": ["http://bad.example/x"]}})
    store.set_address_note(sid, "0x401000", "label", "entry")
    hid = store.add_hypothesis(
        sid, kind="persistence", explanation="may persist",
        source="static", confidence="low",
        confidence_basis="single string hit")
    store.set_hypothesis_state(hid, "confirmed")
    store.add_annotation("sample", sid, "triage started")
    run_id = store.db.execute(
        "INSERT INTO analysis_runs (sample_id, vm_profile, started_at,"
        " ended_at, status) VALUES (?,?,?,?,?)",
        (sid, "win10", 100.0, 200.0, "completed")).lastrowid
    store.db.execute(
        "INSERT INTO runtime_events (run_id, ts, category, operation)"
        " VALUES (?,?,?,?)", (run_id, 150.0, "process", "create"))
    store.db.commit()
    return store, inv, sid


def test_project_round_trip_loses_nothing(tmp_path):
    store, inv, sid = _filled_store(tmp_path)
    dest = str(tmp_path / "case-1.mhproj.json")
    export_project(store, inv, dest)
    original_bytes = sample_bytes(store, sid)
    original_findings = store.findings_for(sid)
    original_hypos = store.hypotheses_for(sid)
    store.close()

    fresh = Store(tmp_path / "data2")
    res = import_project(fresh, dest)
    new_sid = res["sample_id_map"][sid]
    assert res["samples"] == 1
    assert sample_bytes(fresh, new_sid) == original_bytes
    nf = fresh.findings_for(new_sid)
    assert [(f["stage"], f["kind"], f["data"]) for f in nf] == \
           [(f["stage"], f["kind"], f["data"]) for f in original_findings]
    nh = fresh.hypotheses_for(new_sid)
    assert [(h["kind"], h["state"]) for h in nh] == \
           [(h["kind"], h["state"]) for h in original_hypos]
    assert nh[0]["state"] == "confirmed"  # analyst state survives
    notes = fresh.address_notes_for(new_sid)
    assert [(n["address"], n["kind"], n["body"]) for n in notes] == \
           [("0x401000", "label", "entry")]
    runs = fresh.db.execute(
        "SELECT vm_profile, status FROM analysis_runs WHERE sample_id=?",
        (new_sid,)).fetchall()
    assert [tuple(r) for r in runs] == [("win10", "completed")]
    ev = fresh.db.execute(
        "SELECT category, operation FROM runtime_events").fetchall()
    assert [tuple(e) for e in ev] == [("process", "create")]
    anns = fresh.annotations_for("sample", new_sid)
    assert [a["body"] for a in anns] == ["triage started"]
    fresh.close()


def test_import_rejects_foreign_files(tmp_path):
    store = Store(tmp_path / "data")
    bad = tmp_path / "x.json"
    bad.write_text('{"format": "other"}')
    import pytest
    with pytest.raises(ValueError):
        import_project(store, str(bad))
    store.close()


def test_import_rejects_bytes_that_do_not_match_recorded_hash(tmp_path):
    """MH-014: samples were stored under the claimed sha256 unchecked."""
    import base64
    import json
    import pytest
    store, inv, sid = _filled_store(tmp_path)
    dest = tmp_path / "p.json"
    export_project(store, inv, str(dest))
    doc = json.loads(dest.read_text())
    raw = bytearray(base64.b64decode(doc["samples"][0]["bytes_b64"]))
    raw[-1] ^= 0xFF
    doc["samples"][0]["bytes_b64"] = base64.b64encode(bytes(raw)).decode()
    dest.write_text(json.dumps(doc))
    fresh = Store(tmp_path / "data2")
    with pytest.raises(ValueError, match="does not match"):
        import_project(fresh, str(dest))
    assert not list((fresh.root / "samples").glob("*"))

"""MH1-PER-002 (X-3): project import is atomic, fully remapped and
lossless; a failure mid-import leaves the destination unchanged."""
from __future__ import annotations

import json

import pytest

from malhound.cli import dispatch
from malhound.db import Store
from malhound.project import export_project, import_project
from tests.test_orchestrator import make_min_pe


def _build_source(tmp_path):
    d = str(tmp_path / "src-data")
    inv = dispatch("create_investigation",
                   {"name": "case", "data_dir": d})["id"]
    pe = make_min_pe(tmp_path / "a.exe")
    sid = dispatch("import_sample",
                   {"investigation_id": inv, "path": str(pe),
                    "data_dir": d})["sample_id"]
    dispatch("run_static_analysis", {"sample_id": sid, "data_dir": d})
    store = Store(d)
    store.add_annotation("investigation", inv, "inv-level note")
    store.add_annotation("sample", sid, "sample note")
    store.set_address_note(sid, "0x401000", "comment", "entry")
    # hypothesis with evidence referencing a real finding
    hid = store.add_hypothesis(
        sid, kind="packer", explanation="high entropy section",
        source="static", confidence="low", confidence_basis="test")
    fid = store.findings_for(sid)[0]["id"]
    store.add_evidence(hid, direction="supporting", ref_type="finding",
                       ref_id=fid, detail={"why": "test link"})
    store.close()
    return d, inv, sid


def _canonical_dump(store: Store, inv_id: int) -> str:
    """Everything an investigation owns, with row ids replaced by stable
    keys, so two investigations compare equal when their content does."""
    samples = []
    for s in store.list_samples(inv_id):
        sid = s["id"]
        runs = [dict(r) for r in store.db.execute(
            "SELECT * FROM analysis_runs WHERE sample_id=? ORDER BY id",
            (sid,)).fetchall()]
        events = [dict(r) for r in store.db.execute(
            "SELECT * FROM runtime_events WHERE run_id IN "
            "(SELECT id FROM analysis_runs WHERE sample_id=?) ORDER BY id",
            (sid,)).fetchall()]
        samples.append({
            "row": {k: s[k] for k in
                    ("sha256", "md5", "sha1", "size", "file_name",
                     "imported_at", "detected_type", "analysis_status")},
            "findings": [{k: f[k] for k in
                          ("stage", "kind", "data", "created_at")}
                         for f in store.findings_for(
                             sid, include_superseded=True)],
            "runs": [{k: r[k] for k in
                      ("kind", "vm_profile", "status", "isolation_report",
                       "limitations", "stages", "started_at", "ended_at")}
                     for r in runs],
            "runtime_events": [{k: e[k] for k in
                                ("ts", "process", "thread", "category",
                                 "operation", "args", "result", "source",
                                 "status")} for e in events],
            "hypotheses": store.hypotheses_for(sid),
            "address_notes": [{k: n[k] for k in
                               ("address", "kind", "body")}
                              for n in store.address_notes_for(sid)],
            "annotations": [a["body"]
                            for a in store.annotations_for("sample", sid)],
        })
    for smp in samples:
        for h in smp["hypotheses"]:
            h.pop("id"); h.pop("sample_id")
            for ev in h.get("evidence", []):
                ev.pop("id"); ev.pop("hypothesis_id")
                ev.pop("ref_id", None)  # compared via resolve test below
    doc = {
        "investigation_annotations": [
            a["body"] for a in store.annotations_for("investigation", inv_id)],
        "samples": samples,
    }
    return json.dumps(doc, sort_keys=True, indent=1)


def test_round_trip_is_lossless(tmp_path):
    src_d, inv, sid = _build_source(tmp_path)
    proj = str(tmp_path / "case.mhp.json")
    store = Store(src_d)
    export_project(store, inv, proj)
    src_dump = _canonical_dump(store, inv)
    store.close()

    dst_d = str(tmp_path / "dst-data")
    dst = Store(dst_d)
    out = import_project(dst, proj)
    new_inv = out["investigation_id"]
    dst_dump = _canonical_dump(dst, new_inv)

    # Evidence refs resolve to real rows in the destination (EVD-002
    # relies on the remap): the exported evidence pointed at a finding.
    new_sid = dst.list_samples(new_inv)[0]["id"]
    hyps = dst.hypotheses_for(new_sid)
    assert hyps and hyps[0]["evidence"]
    ev = hyps[0]["evidence"][0]
    assert ev["ref_type"] == "finding" and ev["ref_id"] is not None
    row = dst.db.execute("SELECT 1 FROM findings WHERE id=?",
                         (ev["ref_id"],)).fetchone()
    assert row is not None, "remapped ref_id must point at a real finding"
    dst.close()
    assert src_dump == dst_dump


def test_failed_import_leaves_destination_unchanged(tmp_path):
    src_d, inv, sid = _build_source(tmp_path)
    proj = tmp_path / "case.mhp.json"
    store = Store(src_d)
    export_project(store, inv, str(proj))
    store.close()

    # Corrupt one finding's payload so a mid-import insert fails.
    doc = json.loads(proj.read_text(encoding="utf-8"))
    doc["samples"][0]["findings"][0]["created_at"] = "not-a-number"
    # created_at is bound as-is; make the failure deterministic instead:
    # break the NOT NULL stage column.
    doc["samples"][0]["findings"][0]["created_at"] = 1.0
    doc["samples"][0]["findings"][0]["stage"] = None
    bad = tmp_path / "bad.mhp.json"
    bad.write_text(json.dumps(doc), encoding="utf-8")

    dst_d = str(tmp_path / "dst-data")
    dst = Store(dst_d)
    before_invs = dst.list_investigations()
    before_blobs = sorted((dst.root / "samples").iterdir())
    with pytest.raises(Exception):
        import_project(dst, str(bad))
    assert dst.list_investigations() == before_invs
    assert dst.db.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0
    assert dst.db.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 0
    leftovers = [p for p in (dst.root / "samples").iterdir()]
    assert [p.name for p in leftovers] == [p.name for p in before_blobs], \
        "staged blobs must be cleaned up on rollback"
    dst.close()


def test_hash_tamper_refused_before_any_write(tmp_path):
    src_d, inv, sid = _build_source(tmp_path)
    proj = tmp_path / "case.mhp.json"
    store = Store(src_d)
    export_project(store, inv, str(proj))
    store.close()
    doc = json.loads(proj.read_text(encoding="utf-8"))
    doc["samples"][0]["row"]["sha256"] = "0" * 64
    bad = tmp_path / "tampered.mhp.json"
    bad.write_text(json.dumps(doc), encoding="utf-8")
    dst = Store(str(tmp_path / "dst-data"))
    with pytest.raises(ValueError, match="does not match"):
        import_project(dst, str(bad))
    assert dst.list_investigations() == []
    dst.close()

"""Portable project files (M5).

export_project writes one JSON document holding everything an
investigation owns: sample bytes (base64), findings, runs, runtime
events, hypotheses, annotations and address notes. import_project
restores it into a fresh investigation in any store, remapping ids.
Jobs are runtime state and deliberately excluded; hypotheses keep
their analyst-confirmed state; nothing is recomputed or "repaired" on
import - the project file is the record, restored as-is.
"""
from __future__ import annotations

import base64
import json
import time
from typing import Any

from .db import Store

FORMAT = "malhound-project"
VERSION = 1


def export_project(store: Store, inv_id: int, dest: str) -> str:
    inv = next((i for i in store.list_investigations() if i["id"] == inv_id),
               None)
    if not inv:
        raise KeyError(f"no investigation {inv_id}")
    samples = []
    for s in store.list_samples(inv_id):
        sid = s["id"]
        from .samples import sample_bytes
        raw = sample_bytes(store, sid)
        runs = [dict(r) for r in store.db.execute(
            "SELECT * FROM analysis_runs WHERE sample_id=? ORDER BY id",
            (sid,)).fetchall()]
        events = [dict(r) for r in store.db.execute(
            "SELECT * FROM runtime_events WHERE run_id IN "
            "(SELECT id FROM analysis_runs WHERE sample_id=?) ORDER BY id",
            (sid,)).fetchall()]
        samples.append({
            "row": {k: s[k] for k in
                    ("id", "sha256", "md5", "sha1", "size", "file_name",
                     "imported_at", "detected_type", "analysis_status")},
            "bytes_b64": base64.b64encode(raw).decode("ascii"),
            "findings": store.findings_for(sid),
            "runs": runs,
            "runtime_events": events,
            "hypotheses": store.hypotheses_for(sid),
            "address_notes": store.address_notes_for(sid),
            "annotations": store.annotations_for("sample", sid),
        })
    doc = {
        "format": FORMAT,
        "version": VERSION,
        "exported_at": time.time(),
        "investigation": inv,
        "samples": samples,
        "note": ("Restored as recorded. Analysis results are not "
                 "recomputed on import; a finding says what it said "
                 "when it was recorded."),
    }
    with open(dest, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1)
    return dest


def import_project(store: Store, src: str,
                   name: str | None = None) -> dict[str, Any]:
    with open(src, encoding="utf-8") as f:
        doc = json.load(f)
    if doc.get("format") != FORMAT:
        raise ValueError(f"not a MALHOUND project file: {src}")
    if doc.get("version") != VERSION:
        raise ValueError(f"unsupported project version {doc.get('version')}")
    inv_id = store.create_investigation(
        name or (doc["investigation"]["name"] + " (imported)"))
    id_map: dict[int, int] = {}
    run_map: dict[int, int] = {}
    for sm in doc["samples"]:
        row = sm["row"]
        raw = base64.b64decode(sm["bytes_b64"])
        new_id = store.restore_sample(
            inv_id, raw, sha256=row["sha256"], md5=row["md5"],
            sha1=row["sha1"], file_name=row["file_name"],
            imported_at=row["imported_at"],
            detected_type=row["detected_type"],
            analysis_status=row["analysis_status"])
        id_map[row["id"]] = new_id
        for f in sm["findings"]:
            store.add_finding(new_id, f["stage"], f["kind"], f["data"],
                              created_at=f["created_at"])
        for r in sm["runs"]:
            new_run = store.restore_run(new_id, r)
            run_map[r["id"]] = new_run
        for e in sm["runtime_events"]:
            store.restore_runtime_event(
                run_map.get(e["run_id"], e["run_id"]), e)
        for h in sm["hypotheses"]:
            store.restore_hypothesis(new_id, h)
        for n in sm["address_notes"]:
            store.set_address_note(new_id, n["address"], n["kind"],
                                   n["body"])
        for a in sm["annotations"]:
            store.restore_annotation("sample", new_id, a)
    return {"investigation_id": inv_id, "samples": len(doc["samples"]),
            "sample_id_map": id_map}

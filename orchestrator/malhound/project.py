"""Portable project files (M5).

export_project writes one JSON document holding everything an
investigation owns: sample bytes (base64), findings, runs, runtime
events, hypotheses WITH their evidence, annotations and address notes.
import_project restores it into a fresh investigation in any store.

MH1-PER-002 (X-3): import is a single database transaction with a full
ID remap table (investigation, sample, finding, run, event, hypothesis,
evidence, annotation, address note); evidence ref_id values are restored
through the remap; every value bound into SQL is a scalar (structured
fields are JSON-encoded here); any error rolls the whole import back and
leaves the destination store unchanged. Sample blob bytes are staged to
temporary files and moved into place only after the transaction
commits, so a failed import never leaves orphan blobs either.

Jobs are runtime state and deliberately excluded; hypotheses keep
their analyst-confirmed state; nothing is recomputed or "repaired" on
import - the project file is the record, restored as-is.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from .db import Store

FORMAT = "malhound-project"
VERSION = 2
READABLE_VERSIONS = (1, 2)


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
            "findings": store.findings_for(sid, include_superseded=True),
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
        "investigation_annotations":
            store.annotations_for("investigation", inv_id),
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
    if doc.get("version") not in READABLE_VERSIONS:
        raise ValueError(f"unsupported project version {doc.get('version')}")

    db = store.db
    staged: list[tuple[Path, Path]] = []   # (temp, final) blob moves
    now = time.time()

    # ---- verify every sample's bytes against its recorded hashes BEFORE
    # touching the database (MH-014): a tampered project is refused whole.
    prepared = []
    for sm in doc["samples"]:
        row = sm["row"]
        raw = base64.b64decode(sm["bytes_b64"])
        actual = {"sha256": hashlib.sha256(raw).hexdigest(),
                  "md5": hashlib.md5(raw).hexdigest(),
                  "sha1": hashlib.sha1(raw).hexdigest()}
        bad = [k for k in actual
               if actual[k] != str(row[k]).lower()]
        if bad:
            raise ValueError(
                f"project sample '{row['file_name']}' does not match its "
                f"recorded {'/'.join(bad)}; refusing to import it")
        prepared.append((sm, row, raw))

    sample_map: dict[int, int] = {}
    run_map: dict[int, int] = {}
    finding_map: dict[int, int] = {}
    event_map: dict[int, int] = {}
    hypothesis_map: dict[int, int] = {}

    try:
        with db:  # one transaction: all-or-nothing
            cur = db.execute(
                "INSERT INTO investigations (name, created_at) VALUES (?, ?)",
                (name or (doc["investigation"]["name"] + " (imported)"),
                 now))
            inv_id = int(cur.lastrowid)
            for a in doc.get("investigation_annotations", []):
                db.execute(
                    "INSERT INTO annotations (target_type, target_id, body,"
                    " created_at) VALUES ('investigation', ?, ?, ?)",
                    (inv_id, a["body"], a.get("created_at", now)))

            for sm, row, raw in prepared:
                blob = store.root / "samples" / row["sha256"]
                if not blob.exists():
                    tmp = store.root / "samples" / (
                        f".staging-{row['sha256']}-{os.getpid()}")
                    tmp.write_bytes(raw)
                    staged.append((tmp, blob))
                cur = db.execute(
                    "INSERT INTO samples (investigation_id, sha256, md5,"
                    " sha1, size, file_name, stored_path, imported_at,"
                    " detected_type, analysis_status)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (inv_id, row["sha256"], row["md5"], row["sha1"],
                     len(raw), row["file_name"], str(blob),
                     row["imported_at"], row["detected_type"],
                     row["analysis_status"]))
                new_sid = int(cur.lastrowid)
                sample_map[row["id"]] = new_sid

                for r in sm["runs"]:
                    cur = db.execute(
                        "INSERT INTO analysis_runs (sample_id, kind,"
                        " vm_profile, started_at, ended_at, status,"
                        " isolation_report, limitations, stages)"
                        " VALUES (?,?,?,?,?,?,?,?,?)",
                        (new_sid, r.get("kind", "dynamic"),
                         r["vm_profile"], r.get("started_at"),
                         r.get("ended_at"), r["status"],
                         _as_json(r.get("isolation_report", {})),
                         _as_json(r.get("limitations", [])),
                         _as_json(r.get("stages", {}))))
                    run_map[r["id"]] = int(cur.lastrowid)

                for f in sm["findings"]:
                    cur = db.execute(
                        "INSERT INTO findings (sample_id, run_id, stage,"
                        " kind, data, created_at) VALUES (?,?,?,?,?,?)",
                        (new_sid, run_map.get(f.get("run_id")),
                         f["stage"], f["kind"], _as_json(f["data"]),
                         f["created_at"]))
                    finding_map[f["id"]] = int(cur.lastrowid)

                for e in sm["runtime_events"]:
                    cur = db.execute(
                        "INSERT INTO runtime_events (run_id, ts, process,"
                        " thread, category, operation, args, result,"
                        " source, status) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (run_map.get(e["run_id"]), e["ts"], e.get("process"),
                         e.get("thread"), e["category"], e["operation"],
                         _as_json(e.get("args", {})), e.get("result"),
                         e.get("source", "frida"),
                         e.get("status", "collected")))
                    event_map[e["id"]] = int(cur.lastrowid)

                for h in sm["hypotheses"]:
                    cur = db.execute(
                        "INSERT INTO hypotheses (sample_id, kind,"
                        " explanation, source, confidence,"
                        " confidence_basis, state, created_at)"
                        " VALUES (?,?,?,?,?,?,?,?)",
                        (new_sid, h["kind"], h["explanation"], h["source"],
                         h["confidence"], h["confidence_basis"], h["state"],
                         h.get("created_at", now)))
                    new_hid = int(cur.lastrowid)
                    hypothesis_map[h["id"]] = new_hid
                    for ev in h.get("evidence", []):
                        ref_id = ev.get("ref_id")
                        if ref_id is not None:
                            if ev["ref_type"] == "finding":
                                ref_id = finding_map.get(ref_id)
                            elif ev["ref_type"] == "runtime_event":
                                ref_id = event_map.get(ref_id)
                            # other ref types are not row references
                        db.execute(
                            "INSERT INTO evidence (hypothesis_id,"
                            " direction, ref_type, ref_id, ref_detail,"
                            " created_at) VALUES (?,?,?,?,?,?)",
                            (new_hid, ev["direction"], ev["ref_type"],
                             ref_id, _as_json(ev.get("ref_detail", {})),
                             ev.get("created_at", now)))

                for n in sm["address_notes"]:
                    db.execute(
                        "INSERT INTO address_notes (sample_id, address,"
                        " kind, body, created_at) VALUES (?,?,?,?,?)",
                        (new_sid, n["address"], n["kind"], n["body"],
                         n.get("created_at", now)))
                for a in sm["annotations"]:
                    db.execute(
                        "INSERT INTO annotations (target_type, target_id,"
                        " body, created_at) VALUES ('sample', ?, ?, ?)",
                        (new_sid, a["body"], a.get("created_at", now)))
    except Exception:
        for tmp, _final in staged:
            tmp.unlink(missing_ok=True)
        raise

    # The database committed; move staged blobs into place. A crash
    # between commit and move leaves rows pointing at absent blobs, so
    # staged names live in the same directory (same filesystem) and the
    # move is atomic per file.
    for tmp, final in staged:
        os.replace(tmp, final)

    return {"investigation_id": inv_id, "samples": len(doc["samples"]),
            "sample_id_map": sample_map, "run_id_map": run_map,
            "finding_id_map": finding_map, "event_id_map": event_map,
            "hypothesis_id_map": hypothesis_map}


def _as_json(value: Any) -> str:
    """Structured fields cross the SQL boundary as JSON text; values
    already exported as JSON strings pass through unchanged."""
    if isinstance(value, str):
        return value
    return json.dumps(value)

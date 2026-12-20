"""SQLite persistence for investigations, samples, findings, runtime events,
hypotheses, evidence items, annotations and jobs.

One database file per MALHOUND data directory; original samples live on the
filesystem under samples/ and are never modified after import. SQLite rows
store metadata and indexed findings; large artifacts (structure JSON,
disassembly listings) live under artifacts/ and are referenced by path.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable

SCHEMA_VERSION = 4

# Ordered migrations: MIGRATIONS[from_version] upgrades the database from
# from_version to from_version + 1. Each entry is a list of SQLite
# statements applied inside one transaction. The SCHEMA constant always
# describes the LATEST layout (used for fresh databases); migrations carry
# older databases forward one version at a time (MH1-PER-001).
MIGRATIONS: dict[int, list[str]] = {
    # v1 -> v2 (MH1-STA-003): findings belong to an analysis run; runs
    # distinguish static from dynamic so "latest completed run per stage"
    # can supersede older static runs without touching dynamic history.
    1: [
        "ALTER TABLE findings ADD COLUMN run_id INTEGER"
        " REFERENCES analysis_runs(id)",
        "CREATE INDEX idx_findings_run ON findings(run_id)",
        "ALTER TABLE analysis_runs ADD COLUMN kind TEXT NOT NULL"
        " DEFAULT 'dynamic'",
    ],
    # v2 -> v3 (MH1-STA-004): each run records the six-state outcome of
    # every stage, so empty, failed, truncated and skipped are
    # distinguishable in the DB, the report and the GUI.
    2: [
        "ALTER TABLE analysis_runs ADD COLUMN stages TEXT NOT NULL"
        " DEFAULT '{}'",
    ],
    # v3 -> v4 (MH1-EVD-004): re-correlation supersedes stale hypotheses
    # under a new correlation_run_id instead of skipping existing kinds.
    3: [
        "ALTER TABLE hypotheses ADD COLUMN correlation_run_id INTEGER",
        "ALTER TABLE hypotheses ADD COLUMN superseded INTEGER NOT NULL"
        " DEFAULT 0",
    ],
}

# MH1-STA-004: the only stage outcomes the DB, report and GUI may show.
STAGE_STATES = ("completed", "completed_empty", "failed", "truncated",
                "skipped", "not_run")


class SchemaError(RuntimeError):
    """The database schema cannot be used by this build of MALHOUND."""


class SchemaTooNewError(SchemaError):
    """The database was written by a newer MALHOUND; refuse to open it."""

    def __init__(self, found: int, supported: int):
        super().__init__(
            f"database schema version {found} is newer than this MALHOUND "
            f"supports (schema version {supported}); refusing to open it - "
            f"use the MALHOUND version that wrote this data directory")
        self.found = found
        self.supported = supported


SCHEMA = """
CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    created_at REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    notes TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    sha256 TEXT NOT NULL,
    md5 TEXT NOT NULL,
    sha1 TEXT NOT NULL,
    size INTEGER NOT NULL,
    file_name TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    imported_at REAL NOT NULL,
    detected_type TEXT NOT NULL DEFAULT 'unknown',
    analysis_status TEXT NOT NULL DEFAULT 'imported',
    UNIQUE (investigation_id, sha256)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_id INTEGER NOT NULL REFERENCES samples(id) ON DELETE CASCADE,
    run_id INTEGER REFERENCES analysis_runs(id),
    stage TEXT NOT NULL,            -- structure | imports | strings | entropy | disasm | ...
    kind TEXT NOT NULL,
    data TEXT NOT NULL,             -- JSON payload
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_sample ON findings(sample_id, stage);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
CREATE TABLE IF NOT EXISTS runtime_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
    ts REAL NOT NULL,
    process TEXT,
    thread TEXT,
    category TEXT NOT NULL,
    operation TEXT NOT NULL,
    args TEXT NOT NULL DEFAULT '{}',   -- JSON
    result TEXT,
    source TEXT NOT NULL DEFAULT 'frida',
    status TEXT NOT NULL DEFAULT 'collected'  -- collected | partial | error
);
CREATE INDEX IF NOT EXISTS idx_events_run ON runtime_events(run_id, ts);
CREATE TABLE IF NOT EXISTS analysis_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_id INTEGER NOT NULL REFERENCES samples(id) ON DELETE CASCADE,
    kind TEXT NOT NULL DEFAULT 'dynamic',  -- static | dynamic
    vm_profile TEXT NOT NULL,
    started_at REAL,
    ended_at REAL,
    status TEXT NOT NULL DEFAULT 'pending',  -- pending | running | stopped | stop_failed | completed | failed | refused
    isolation_report TEXT NOT NULL DEFAULT '{}',  -- JSON: what was verified
    limitations TEXT NOT NULL DEFAULT '[]',       -- JSON: collection gaps
    stages TEXT NOT NULL DEFAULT '{}'             -- JSON: stage -> {status, detail}
);
CREATE TABLE IF NOT EXISTS hypotheses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_id INTEGER NOT NULL REFERENCES samples(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    explanation TEXT NOT NULL,
    source TEXT NOT NULL,            -- static | dynamic | correlated
    confidence TEXT NOT NULL,        -- indicator | corroborated | strong, with basis below
    confidence_basis TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'proposed',  -- proposed | confirmed | rejected | needs_investigation
    correlation_run_id INTEGER,     -- analysis_runs id of the correlation that produced this version
    superseded INTEGER NOT NULL DEFAULT 0,  -- 1 = replaced by a newer correlation, kept for history
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hypothesis_id INTEGER NOT NULL REFERENCES hypotheses(id) ON DELETE CASCADE,
    direction TEXT NOT NULL,         -- supporting | contradicting | missing
    ref_type TEXT NOT NULL,          -- finding | runtime_event | import | string | section | analysis_run | sample
    ref_id INTEGER,
    ref_detail TEXT NOT NULL DEFAULT '{}',  -- JSON snapshot of the referenced fact
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_hyp ON evidence(hypothesis_id);
CREATE TABLE IF NOT EXISTS address_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_id INTEGER NOT NULL,
    address TEXT NOT NULL,          -- hex VA, e.g. "0x401000"
    kind TEXT NOT NULL,             -- comment | label | bookmark
    body TEXT NOT NULL,
    created_at REAL NOT NULL,
    UNIQUE (sample_id, address, kind)
);
CREATE TABLE IF NOT EXISTS annotations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL,       -- investigation | sample | hypothesis | evidence | address
    target_id INTEGER NOT NULL,
    body TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',  -- pending | running | completed | failed | canceled
    progress REAL NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    ended_at REAL
);
"""


class Store:
    def __init__(self, data_dir: str | Path):
        self.root = Path(data_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "samples").mkdir(exist_ok=True)
        (self.root / "artifacts").mkdir(exist_ok=True)
        # One sqlite3 connection PER THREAD (thread-local), not one
        # shared connection. The old shared connection raced under the
        # job runner: sqlite3 opens an implicit transaction on the
        # first write and holds it until commit, so two worker threads
        # writing at once produced "cannot start a transaction within
        # a transaction" (observed on Windows CI where the barrier
        # aligns both writers; X-... run-scoped findings). WAL allows
        # one writer + many readers across connections; busy_timeout
        # makes the second writer wait instead of failing.
        self._db_path = self.root / "malhound.db"
        self._conns = threading.local()
        self._active_run = threading.local()  # per-job-thread current run
        self._open_or_migrate()
        self.db.commit()

    @property
    def db(self) -> sqlite3.Connection:
        c = getattr(self._conns, "conn", None)
        if c is None:
            c = sqlite3.connect(self._db_path, check_same_thread=False)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA busy_timeout=5000")
            self._conns.conn = c
        return c

    # ---- schema versioning (MH1-PER-001) ----

    def _open_or_migrate(self) -> None:
        current = int(self.db.execute("PRAGMA user_version").fetchone()[0])
        has_tables = self.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='investigations'").fetchone() is not None
        if current > SCHEMA_VERSION:
            raise SchemaTooNewError(current, SCHEMA_VERSION)
        if current == 0:
            # Either a fresh directory, or a legacy database written before
            # schema versioning existed. A legacy database with tables has
            # exactly the v1 layout, so it becomes v1 by stamping it and
            # migrates forward like any stamped v1 database; creating the
            # latest schema first would build v2 indexes over v1 tables.
            if has_tables:
                current = 1
            else:
                self.db.executescript(SCHEMA)
                current = SCHEMA_VERSION
            self.db.execute(f"PRAGMA user_version={current}")
        while current < SCHEMA_VERSION:
            statements = MIGRATIONS.get(current)
            if statements is None:
                raise SchemaError(
                    f"no migration registered from schema version {current} "
                    f"to {current + 1}; cannot open this database")
            self._backup_before_migration(current)
            self._apply_migration(current, statements)
            current += 1
        # Defensive: a database at the current version must really have the
        # current tables (covers hand-stamped user_version values).
        self.db.executescript(SCHEMA)

    def _apply_migration(self, from_version: int,
                         statements: list[str]) -> None:
        """Apply one migration atomically, or not at all.

        Python's sqlite3 legacy isolation mode does not wrap DDL in the
        surrounding `with conn:` block, so an interrupted migration used to
        leave some ALTERs applied while `user_version` still named the old
        version - and the next open then failed on `duplicate column name`
        (decision report F6). Taking explicit control of the transaction
        makes the statements and the version bump commit together."""
        conn = self.db
        prev = conn.isolation_level
        conn.isolation_level = None  # explicit BEGIN/COMMIT below
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for stmt in statements:
                    conn.execute(stmt)
                conn.execute(f"PRAGMA user_version={from_version + 1}")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        finally:
            conn.isolation_level = prev

    def _backup_before_migration(self, from_version: int) -> Path:
        """Copy the live database (WAL included) next to the original
        before any migration runs; returns the backup path."""
        backup = self.root / f"malhound.db.backup-v{from_version}"
        dst = sqlite3.connect(backup)
        try:
            self.db.backup(dst)
        finally:
            dst.close()
        return backup

    def close(self) -> None:
        """Close THIS thread's connection only. Closing another
        thread's sqlite3 connection while that thread is inside it is a
        use-after-free - it segfaulted in CI when a test tore its Store
        down while a job worker was mid-job_update (test_serve, ubuntu
        runner). Other threads' connections are left to GC/process
        exit; each holds a WAL-mode file handle that does not block new
        Stores on other data dirs."""
        c = getattr(self._conns, "conn", None)
        if c is not None:
            try:
                c.close()
            except sqlite3.Error:
                pass
            self._conns.conn = None

    # ---- investigations ----

    def create_investigation(self, name: str) -> int:
        cur = self.db.execute(
            "INSERT INTO investigations (name, created_at) VALUES (?, ?)",
            (name, time.time()))
        self.db.commit()
        return int(cur.lastrowid)

    def delete_investigation(self, inv_id: int) -> None:
        # Sample blobs are content-addressed (samples/<sha256>) and shared
        # across investigations; a blob is unlinked only when no remaining
        # sample row references its hash (MH1-PER-004, X-4).
        hashes = [r["sha256"] for r in self.db.execute(
            "SELECT sha256 FROM samples WHERE investigation_id=?", (inv_id,))]
        self.db.execute("DELETE FROM investigations WHERE id=?", (inv_id,))
        self.db.commit()
        for h in hashes:
            still_used = self.db.execute(
                "SELECT 1 FROM samples WHERE sha256=? LIMIT 1", (h,)).fetchone()
            if still_used:
                continue
            blob = self.root / "samples" / h
            try:
                blob.unlink(missing_ok=True)
            except PermissionError:
                # Windows refuses to unlink a read-only file; blobs are
                # stored read-only, so clear the attribute and retry
                # (MH1-PER-007 - mechanism, not verified on Windows here).
                blob.chmod(0o600)
                blob.unlink(missing_ok=True)

    def rename_investigation(self, inv_id: int, name: str) -> None:
        self.db.execute("UPDATE investigations SET name=? WHERE id=?", (name, inv_id))
        self.db.commit()

    def list_investigations(self) -> list[dict[str, Any]]:
        rows = self.db.execute(
            "SELECT * FROM investigations ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    # ---- samples ----

    def find_sample_by_hash(self, inv_id: int, sha256: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT * FROM samples WHERE investigation_id=? AND sha256=?",
            (inv_id, sha256)).fetchone()
        return dict(row) if row else None

    def add_sample(self, inv_id: int, *, sha256: str, md5: str, sha1: str,
                   size: int, file_name: str, stored_path: str,
                   detected_type: str) -> int:
        cur = self.db.execute(
            """INSERT INTO samples
               (investigation_id, sha256, md5, sha1, size, file_name,
                stored_path, imported_at, detected_type)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (inv_id, sha256, md5, sha1, size, file_name, stored_path,
             time.time(), detected_type))
        self.db.commit()
        return int(cur.lastrowid)

    def get_sample(self, sample_id: int) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM samples WHERE id=?", (sample_id,)).fetchone()
        return dict(row) if row else None

    def list_samples(self, inv_id: int) -> list[dict[str, Any]]:
        rows = self.db.execute(
            "SELECT * FROM samples WHERE investigation_id=? ORDER BY imported_at DESC",
            (inv_id,)).fetchall()
        return [dict(r) for r in rows]

    def set_sample_status(self, sample_id: int, status: str) -> None:
        self.db.execute("UPDATE samples SET analysis_status=? WHERE id=?",
                        (status, sample_id))
        self.db.commit()

    # ---- findings ----

    def begin_run(self, sample_id: int, kind: str,
                  vm_profile: str = "") -> int:
        """Open an analysis run; returns its id. Findings written with
        this run_id belong to it (MH1-STA-003)."""
        cur = self.db.execute(
            "INSERT INTO analysis_runs (sample_id, kind, vm_profile,"
            " started_at, status) VALUES (?,?,?,?,'running')",
            (sample_id, kind, vm_profile, time.time()))
        self.db.commit()
        # Job threads run concurrently on one Store; the active run is
        # per-thread so two overlapping analyses never swap run ids.
        self._active_run.run_id = int(cur.lastrowid)
        return int(self._active_run.run_id)

    def end_run(self, run_id: int, status: str) -> None:
        self.db.execute(
            "UPDATE analysis_runs SET status=?, ended_at=? WHERE id=?",
            (status, time.time(), run_id))
        self.db.commit()
        if getattr(self._active_run, "run_id", None) == run_id:
            self._active_run.run_id = None

    # ---- per-stage outcomes (MH1-STA-004) ----

    def set_stage_status(self, run_id: int, stage: str, status: str,
                         detail: str = "") -> None:
        if status not in STAGE_STATES:
            raise ValueError(f"unknown stage status {status!r}; "
                             f"must be one of {', '.join(STAGE_STATES)}")
        row = self.db.execute(
            "SELECT stages FROM analysis_runs WHERE id=?", (run_id,)).fetchone()
        stages = json.loads(row["stages"]) if row else {}
        stages[stage] = {"status": status, "detail": detail}
        self.db.execute(
            "UPDATE analysis_runs SET stages=? WHERE id=?",
            (json.dumps(stages), run_id))
        self.db.commit()

    def stage_statuses(self, run_id: int) -> dict[str, dict[str, str]]:
        row = self.db.execute(
            "SELECT stages FROM analysis_runs WHERE id=?", (run_id,)).fetchone()
        return json.loads(row["stages"]) if row else {}

    def latest_static_stage_statuses(
            self, sample_id: int) -> tuple[int | None, dict[str, dict[str, str]]]:
        """(run_id, stage statuses) of the newest static run, completed or
        not: the status of a failed run is exactly what the report must
        show (MH1-STA-004)."""
        row = self.db.execute(
            "SELECT id, stages FROM analysis_runs WHERE sample_id=?"
            " AND kind='static' ORDER BY id DESC LIMIT 1",
            (sample_id,)).fetchone()
        if not row:
            return None, {}
        return int(row["id"]), json.loads(row["stages"])

    def runs_for(self, sample_id: int,
                 kind: str | None = None) -> list[dict[str, Any]]:
        if kind:
            rows = self.db.execute(
                "SELECT * FROM analysis_runs WHERE sample_id=? AND kind=?"
                " ORDER BY id", (sample_id, kind)).fetchall()
        else:
            rows = self.db.execute(
                "SELECT * FROM analysis_runs WHERE sample_id=? ORDER BY id",
                (sample_id,)).fetchall()
        return [dict(r) for r in rows]

    def _latest_run_per_stage(self, sample_id: int) -> dict[str, int]:
        """Newest completed run holding findings for each stage."""
        rows = self.db.execute(
            "SELECT f.stage, f.run_id FROM findings f"
            " JOIN analysis_runs r ON r.id = f.run_id"
            " WHERE f.sample_id=? AND r.status='completed'"
            " ORDER BY r.started_at DESC, r.id DESC", (sample_id,)).fetchall()
        latest: dict[str, int] = {}
        for r in rows:
            latest.setdefault(r["stage"], r["run_id"])
        return latest

    def add_finding(self, sample_id: int, stage: str, kind: str,
                    data: Any, created_at: float | None = None,
                    run_id: int | None = None) -> int:
        if run_id is None:
            run_id = getattr(self._active_run, "run_id", None)
        cur = self.db.execute(
            "INSERT INTO findings (sample_id, run_id, stage, kind, data, created_at)"
            " VALUES (?,?,?,?,?,?)",
            (sample_id, run_id, stage, kind, json.dumps(data),
             created_at if created_at is not None else time.time()))
        self.db.commit()
        return int(cur.lastrowid)

    def findings_for(self, sample_id: int, stage: str | None = None,
                     include_superseded: bool = False) -> list[dict[str, Any]]:
        """Visible findings: the latest completed run's findings per stage
        (MH1-STA-003). Findings with no run (legacy or run-less sources
        such as correlation) stay visible for stages no completed run
        covers. include_superseded=True returns every row with a
        'superseded' flag instead."""
        latest = self._latest_run_per_stage(sample_id)
        covered = set(latest)
        if stage:
            rows = self.db.execute(
                "SELECT f.*, r.status AS run_status FROM findings f"
                " LEFT JOIN analysis_runs r ON r.id = f.run_id"
                " WHERE f.sample_id=? AND f.stage=? ORDER BY f.id",
                (sample_id, stage)).fetchall()
        else:
            rows = self.db.execute(
                "SELECT f.*, r.status AS run_status FROM findings f"
                " LEFT JOIN analysis_runs r ON r.id = f.run_id"
                " WHERE f.sample_id=? ORDER BY f.id",
                (sample_id,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["data"] = json.loads(d["data"])
            run = d.get("run_id")
            if d["stage"] in covered:
                visible = run == latest[d["stage"]]
            else:
                # No completed run covers this stage: keep legacy run-less
                # findings (correlation sources, pre-run databases) and
                # partial findings from failed/interrupted runs visible.
                visible = run is None or d.get("run_status") != "completed"
            d["superseded"] = not visible
            if not include_superseded and not visible:
                continue
            out.append(d)
        return out

    # ---- hypotheses / evidence / annotations ----

    def add_hypothesis(self, sample_id: int, *, kind: str, explanation: str,
                       source: str, confidence: str, confidence_basis: str,
                       state: str = "proposed",
                       correlation_run_id: int | None = None) -> int:
        cur = self.db.execute(
            """INSERT INTO hypotheses
               (sample_id, kind, explanation, source, confidence,
                confidence_basis, state, correlation_run_id, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (sample_id, kind, explanation, source, confidence,
             confidence_basis, state, correlation_run_id, time.time()))
        self.db.commit()
        return int(cur.lastrowid)

    def supersede_hypothesis(self, hyp_id: int) -> None:
        self.db.execute("UPDATE hypotheses SET superseded=1 WHERE id=?",
                        (hyp_id,))
        self.db.commit()

    def set_hypothesis_state(self, hyp_id: int, state: str) -> None:
        if state not in ("proposed", "confirmed", "rejected", "needs_investigation"):
            raise ValueError(f"bad hypothesis state: {state}")
        self.db.execute("UPDATE hypotheses SET state=? WHERE id=?", (state, hyp_id))
        self.db.commit()

    def add_evidence(self, hyp_id: int, *, direction: str, ref_type: str,
                     ref_id: int | None, detail: Any) -> int:
        if direction not in ("supporting", "contradicting", "missing"):
            raise ValueError(f"bad evidence direction: {direction}")
        cur = self.db.execute(
            """INSERT INTO evidence
               (hypothesis_id, direction, ref_type, ref_id, ref_detail, created_at)
               VALUES (?,?,?,?,?,?)""",
            (hyp_id, direction, ref_type, ref_id,
             json.dumps(detail), time.time()))
        self.db.commit()
        return int(cur.lastrowid)

    def hypotheses_for(self, sample_id: int,
                       include_superseded: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM hypotheses WHERE sample_id=?"
        if not include_superseded:
            sql += " AND superseded=0"
        rows = self.db.execute(sql + " ORDER BY id", (sample_id,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            ev = self.db.execute(
                "SELECT * FROM evidence WHERE hypothesis_id=? ORDER BY id",
                (d["id"],)).fetchall()
            d["evidence"] = [
                {**dict(e), "ref_detail": json.loads(e["ref_detail"])} for e in ev]
            out.append(d)
        return out

    def add_annotation(self, target_type: str, target_id: int, body: str) -> int:
        cur = self.db.execute(
            "INSERT INTO annotations (target_type, target_id, body, created_at)"
            " VALUES (?,?,?,?)",
            (target_type, target_id, body, time.time()))
        self.db.commit()
        return int(cur.lastrowid)

    # ---- project restore (M5): reinsert recorded rows as-is ----

    def restore_sample(self, inv_id: int, raw: bytes, *, sha256: str,
                       md5: str, sha1: str, file_name: str,
                       imported_at: float, detected_type: str,
                       analysis_status: str) -> int:
        import hashlib
        actual = {"sha256": hashlib.sha256(raw).hexdigest(),
                  "md5": hashlib.md5(raw).hexdigest(),
                  "sha1": hashlib.sha1(raw).hexdigest()}
        claimed = {"sha256": sha256, "md5": md5, "sha1": sha1}
        bad = [k for k in actual if actual[k] != str(claimed[k]).lower()]
        if bad:
            # A tampered or corrupt project must not store bytes under a
            # hash they do not have (MH-014).
            raise ValueError(
                f"project sample '{file_name}' does not match its recorded "
                f"{'/'.join(bad)}; refusing to import it")
        dest = self.root / "samples" / sha256
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not dest.exists():
            dest.write_bytes(raw)
        cur = self.db.execute(
            "INSERT INTO samples (investigation_id, sha256, md5, sha1,"
            " size, file_name, stored_path, imported_at, detected_type,"
            " analysis_status) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (inv_id, sha256, md5, sha1, len(raw), file_name,
             str(dest), imported_at, detected_type,
             analysis_status))
        self.db.commit()
        return int(cur.lastrowid)

    def restore_run(self, sample_id: int, r: dict[str, Any]) -> int:
        cur = self.db.execute(
            "INSERT INTO analysis_runs (sample_id, vm_profile, started_at,"
            " ended_at, status, isolation_report, limitations)"
            " VALUES (?,?,?,?,?,?,?)",
            (sample_id, r["vm_profile"], r.get("started_at"),
             r.get("ended_at"), r["status"],
             r.get("isolation_report", "{}"), r.get("limitations", "[]")))
        self.db.commit()
        return int(cur.lastrowid)

    def restore_runtime_event(self, run_id: int, e: dict[str, Any]) -> int:
        cur = self.db.execute(
            "INSERT INTO runtime_events (run_id, ts, process, thread,"
            " category, operation, args, result, source, status)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (run_id, e["ts"], e.get("process"), e.get("thread"),
             e["category"], e["operation"], e.get("args", "{}"),
             e.get("result"), e.get("source", "frida"),
             e.get("status", "collected")))
        self.db.commit()
        return int(cur.lastrowid)

    def restore_hypothesis(self, sample_id: int, h: dict[str, Any]) -> int:
        cur = self.db.execute(
            "INSERT INTO hypotheses (sample_id, kind, explanation, source,"
            " confidence, confidence_basis, state, created_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (sample_id, h["kind"], h["explanation"], h["source"],
             h["confidence"], h["confidence_basis"], h["state"],
             h.get("created_at", time.time())))
        hid = int(cur.lastrowid)
        for e in h.get("evidence", []):
            self.db.execute(
                "INSERT INTO evidence (hypothesis_id, direction, ref_type,"
                " ref_id, ref_detail, created_at) VALUES (?,?,?,?,?,?)",
                (hid, e["direction"], e["ref_type"], e.get("ref_id"),
                 e.get("ref_detail", "{}"),
                 e.get("created_at", time.time())))
        self.db.commit()
        return hid

    def restore_annotation(self, target_type: str, target_id: int,
                           a: dict[str, Any]) -> int:
        cur = self.db.execute(
            "INSERT INTO annotations (target_type, target_id, body,"
            " created_at) VALUES (?,?,?,?)",
            (target_type, target_id, a["body"],
             a.get("created_at", time.time())))
        self.db.commit()
        return int(cur.lastrowid)

    def set_address_note(self, sample_id: int, address: str, kind: str,
                         body: str) -> None:
        """One note per (sample, address, kind): setting again replaces.
        An empty body deletes - the analyst's removal is honored."""
        assert kind in ("comment", "label", "bookmark")
        if body:
            self.db.execute(
                "INSERT INTO address_notes (sample_id, address, kind, body,"
                " created_at) VALUES (?,?,?,?,?)"
                " ON CONFLICT (sample_id, address, kind)"
                " DO UPDATE SET body=excluded.body",
                (sample_id, address, kind, body, time.time()))
        else:
            self.db.execute(
                "DELETE FROM address_notes WHERE sample_id=? AND address=?"
                " AND kind=?", (sample_id, address, kind))
        self.db.commit()

    def address_notes_for(self, sample_id: int) -> list[dict[str, Any]]:
        rows = self.db.execute(
            "SELECT * FROM address_notes WHERE sample_id=? ORDER BY address",
            (sample_id,)).fetchall()
        return [dict(r) for r in rows]

    def annotations_for(self, target_type: str, target_id: int) -> list[dict[str, Any]]:
        rows = self.db.execute(
            "SELECT * FROM annotations WHERE target_type=? AND target_id=?"
            " ORDER BY created_at", (target_type, target_id)).fetchall()
        return [dict(r) for r in rows]

    def add_runtime_event(self, run_id: int, ev: dict[str, Any]) -> int:
        row_id = self.db.execute(
            "INSERT INTO runtime_events"
            " (run_id, ts, process, thread, category, operation, args,"
            "  result, source, status)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (run_id, ev["ts"], ev.get("process"), ev.get("thread"),
             ev["category"], ev["operation"], ev.get("args", "{}"),
             ev.get("result"), ev.get("source", "frida"),
             ev.get("status", "collected"))).lastrowid
        self.db.commit()
        return row_id

    # ---- jobs ----

    def job_create(self, kind: str, target_type: str, target_id: int) -> int:
        cur = self.db.execute(
            "INSERT INTO jobs (kind, target_type, target_id, created_at)"
            " VALUES (?,?,?,?)", (kind, target_type, target_id, time.time()))
        self.db.commit()
        return int(cur.lastrowid)

    def job_update(self, job_id: int, *, status: str | None = None,
                   progress: float | None = None, detail: str | None = None) -> None:
        sets, vals = [], []
        if status is not None:
            sets.append("status=?"); vals.append(status)
            if status in ("completed", "failed", "canceled"):
                sets.append("ended_at=?"); vals.append(time.time())
        if progress is not None:
            sets.append("progress=?"); vals.append(progress)
        if detail is not None:
            sets.append("detail=?"); vals.append(detail)
        if not sets:
            return
        vals.append(job_id)
        self.db.execute(f"UPDATE jobs SET {', '.join(sets)} WHERE id=?", vals)
        self.db.commit()

    def jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self.db.execute(
            "SELECT * FROM jobs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def reap_interrupted_jobs(self) -> int:
        """Mark jobs still pending/running from a process that is gone.

        Job workers live and die with their process; when the app closes
        mid-job, the rows would otherwise show as live work forever. On
        open they become 'interrupted' with the reason recorded, never
        silently deleted. Returns how many were reaped."""
        cur = self.db.execute(
            "UPDATE jobs SET status='interrupted', ended_at=?, "
            "detail='the previous process exited before this job "
            "finished; it did not run to completion and its partial "
            "output, if any, is not marked as a result' "
            "WHERE status IN ('pending','running')", (time.time(),))
        self.db.commit()
        return int(cur.rowcount)

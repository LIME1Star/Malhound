"""MH1-PER-001: schema versioning, migration framework, refuse-newer."""
from __future__ import annotations

import sqlite3

import pytest

from malhound.db import (MIGRATIONS, SCHEMA, SCHEMA_VERSION, SchemaError,
                         SchemaTooNewError, Store)


def _user_version(db: sqlite3.Connection) -> int:
    return int(db.execute("PRAGMA user_version").fetchone()[0])


def test_fresh_database_is_stamped_with_current_version(tmp_path):
    store = Store(tmp_path / "data")
    assert _user_version(store.db) == SCHEMA_VERSION
    store.db.execute("INSERT INTO investigations (name, created_at) VALUES ('x', 1)")
    store.close()


def test_legacy_unversioned_database_is_adopted_as_v1(tmp_path):
    # A data directory written before versioning existed: the v1 layout
    # (findings without run_id, runs without kind), user_version = 0.
    root = tmp_path / "data"
    root.mkdir()
    db = sqlite3.connect(root / "malhound.db")
    db.executescript("""
        CREATE TABLE investigations (id INTEGER PRIMARY KEY, name TEXT,
                                     created_at REAL, status TEXT, notes TEXT);
        CREATE TABLE findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sample_id INTEGER NOT NULL,
            stage TEXT NOT NULL, kind TEXT NOT NULL,
            data TEXT NOT NULL, created_at REAL NOT NULL);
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
    """)
    db.execute("INSERT INTO investigations (name, created_at) VALUES ('keep', 1)")
    db.execute("INSERT INTO findings (sample_id, stage, kind, data,"
               " created_at) VALUES (1, 'structure', 'k', '{}', 1)")
    db.commit()
    db.close()

    store = Store(root)
    # Adopted as v1, then migrated forward like any stamped v1 database.
    assert _user_version(store.db) == SCHEMA_VERSION
    names = [r["name"] for r in store.db.execute("SELECT name FROM investigations")]
    assert names == ["keep"]
    rows = store.findings_for(1, include_superseded=True)
    assert len(rows) == 1 and rows[0]["run_id"] is None
    cols = {r[1] for r in store.db.execute("PRAGMA table_info(analysis_runs)")}
    assert "kind" in cols
    store.close()


def test_newer_database_is_refused_with_clear_message(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    db = sqlite3.connect(root / "malhound.db")
    db.execute(f"PRAGMA user_version={SCHEMA_VERSION + 1}")
    db.close()

    with pytest.raises(SchemaTooNewError) as excinfo:
        Store(root)
    msg = str(excinfo.value)
    assert str(SCHEMA_VERSION + 1) in msg and str(SCHEMA_VERSION) in msg
    assert "newer" in msg


def test_missing_migration_is_a_clear_error(tmp_path, monkeypatch):
    # Simulate a build at v{N+1} opening a v{N} database for which no
    # migration is registered.
    root = tmp_path / "data"
    root.mkdir()
    db = sqlite3.connect(root / "malhound.db")
    db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    db.close()

    monkeypatch.setattr("malhound.db.SCHEMA_VERSION", SCHEMA_VERSION + 1)
    with pytest.raises(SchemaError, match="no migration"):
        Store(root)


def test_migration_backs_up_and_preserves_rows(tmp_path, monkeypatch):
    # Fixture: a database one version behind with a row to preserve.
    root = tmp_path / "data"
    root.mkdir()
    db = sqlite3.connect(root / "malhound.db")
    db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    db.execute("CREATE TABLE investigations (id INTEGER PRIMARY KEY, name TEXT)")
    db.execute("INSERT INTO investigations (name) VALUES ('preserved')")
    db.commit()
    db.close()

    monkeypatch.setattr("malhound.db.SCHEMA_VERSION", SCHEMA_VERSION + 1)
    monkeypatch.setitem(MIGRATIONS, SCHEMA_VERSION,
                        ["ALTER TABLE investigations ADD COLUMN marker TEXT DEFAULT ''"])
    store = Store(root)
    assert _user_version(store.db) == SCHEMA_VERSION + 1
    rows = store.db.execute("SELECT name, marker FROM investigations").fetchall()
    assert [dict(r) for r in rows] == [{"name": "preserved", "marker": ""}]
    assert (root / f"malhound.db.backup-v{SCHEMA_VERSION}").exists()
    # The backup holds the pre-migration data.
    bak = sqlite3.connect(root / f"malhound.db.backup-v{SCHEMA_VERSION}")
    assert [r[0] for r in bak.execute("SELECT name FROM investigations")] == ["preserved"]
    bak.close()
    store.close()


def test_migration_is_atomic_under_failure(tmp_path):
    """F6: an interrupted migration must leave nothing behind.

    Python's sqlite3 legacy isolation does not wrap DDL in `with conn:`, so
    a failing migration used to leave earlier ALTERs applied while
    user_version still named the old version, and the next open failed on
    `duplicate column name`.
    """
    store = Store(tmp_path / "data")
    before = _user_version(store.db)
    with pytest.raises(sqlite3.OperationalError):
        store._apply_migration(before, [
            "ALTER TABLE findings ADD COLUMN zz_partial TEXT",
            "THIS IS NOT VALID SQL"])
    assert _user_version(store.db) == before
    cols = {r[1] for r in store.db.execute("PRAGMA table_info(findings)")}
    assert "zz_partial" not in cols
    # the connection is usable and the database still opens cleanly
    store.db.execute("SELECT 1 FROM findings").fetchall()
    store.close()
    Store(tmp_path / "data").close()

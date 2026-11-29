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
    # A data directory written before versioning existed: full v1 tables,
    # user_version = 0.
    root = tmp_path / "data"
    root.mkdir()
    db = sqlite3.connect(root / "malhound.db")
    db.executescript(SCHEMA)
    db.execute("INSERT INTO investigations (name, created_at) VALUES ('keep', 1)")
    db.commit()
    db.close()

    store = Store(root)
    assert _user_version(store.db) == SCHEMA_VERSION
    names = [r["name"] for r in store.db.execute("SELECT name FROM investigations")]
    assert names == ["keep"]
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

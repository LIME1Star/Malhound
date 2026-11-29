"""MH1-PER-004 (X-4): content-addressed sample blobs are reference-counted;
deleting one investigation never pulls shared bytes from under another."""
from __future__ import annotations

from pathlib import Path

from malhound.cli import dispatch
from malhound.db import Store
from tests.test_orchestrator import make_min_pe


def _setup(tmp_path):
    d = str(tmp_path / "data")
    inv_a = dispatch("create_investigation",
                     {"name": "a", "data_dir": d})["id"]
    inv_b = dispatch("create_investigation",
                     {"name": "b", "data_dir": d})["id"]
    pe = make_min_pe(tmp_path / "shared.exe")
    sid_a = dispatch("import_sample",
                     {"investigation_id": inv_a, "path": str(pe),
                      "data_dir": d})["sample_id"]
    sid_b = dispatch("import_sample",
                     {"investigation_id": inv_b, "path": str(pe),
                      "data_dir": d})["sample_id"]
    store = Store(d)
    sha = store.get_sample(sid_a)["sha256"]
    store.close()
    blob = Path(d) / "samples" / sha
    assert blob.exists()
    return d, inv_a, inv_b, sid_a, sid_b, blob


def test_deleting_one_of_two_investigations_keeps_shared_blob(tmp_path):
    d, inv_a, inv_b, sid_a, sid_b, blob = _setup(tmp_path)
    dispatch("delete_investigation",
             {"investigation_id": inv_a, "data_dir": d})
    assert blob.exists(), "shared blob must survive deleting one referrer"
    store = Store(d)
    assert store.get_sample(sid_a) is None
    survivor = store.get_sample(sid_b)
    assert survivor is not None and survivor["sha256"] == blob.name
    store.close()
    # The survivor still opens and its bytes are intact.
    out = dispatch("run_static_analysis",
                   {"sample_id": sid_b, "data_dir": d})
    assert out is not None


def test_deleting_last_referrer_removes_blob(tmp_path):
    d, inv_a, inv_b, sid_a, sid_b, blob = _setup(tmp_path)
    dispatch("delete_investigation",
             {"investigation_id": inv_a, "data_dir": d})
    dispatch("delete_investigation",
             {"investigation_id": inv_b, "data_dir": d})
    assert not blob.exists(), "last delete must reclaim the blob"


def test_delete_removes_rows_and_rename_roundtrip(tmp_path):
    d, inv_a, inv_b, sid_a, sid_b, blob = _setup(tmp_path)
    dispatch("rename_investigation",
             {"investigation_id": inv_b, "name": "b-renamed", "data_dir": d})
    names = {i["name"] for i in dispatch("list_investigations",
                                         {"data_dir": d})}
    assert names == {"a", "b-renamed"}
    dispatch("delete_investigation",
             {"investigation_id": inv_b, "data_dir": d})
    store = Store(d)
    assert store.get_sample(sid_b) is None
    assert blob.exists()  # inv_a still references it
    store.close()

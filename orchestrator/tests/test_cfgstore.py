"""Sharded CFG artifact: size cap, completeness, and schema compatibility."""
from __future__ import annotations

import json

from malhound.cfgstore import (index_path, is_sharded, load_full,
                               read_function, shard_path, write)


def _cfg():
    """Two functions, one edge out of the second, one unowned edge."""
    def blk(start, end, va_list):
        return {"start": start, "end": end,
                "instruction_count": len(va_list),
                "instructions": [{"va": v, "bytes": "90", "mnemonic": "nop",
                                  "operands": ""} for v in va_list]}
    blocks = [blk("0x1000", "0x1001", ["0x1000", "0x1001"]),
              blk("0x1010", "0x1010", ["0x1010"]),
              blk("0x2000", "0x2001", ["0x2000", "0x2001"])]
    edges = [{"from": "0x1000", "to": "0x1010", "type": "jump"},
             {"from": "0x1010", "to": "0x2000", "type": "call"},
             {"from": "0x9999", "to": "0x1000", "type": "jump"}]
    functions = [{"va": "0x1000", "blocks": ["0x1000", "0x1010"]},
                 {"va": "0x2000", "blocks": ["0x2000"]}]
    labels = {b["start"]: {"title": "t", "kind": "plain",
                           "confidence": "inferred"} for b in blocks}
    return {"blocks": blocks, "edges": edges, "functions": functions,
            "semantics": {"blocks": labels, "stats": {"calls_unresolved": 0}},
            "coverage": {"reached_fraction": 0.5}, "ownership": {},
            "limitations": ["a limitation"], "jump_tables": [],
            "seeding": {}}


def test_index_carries_counts_and_no_instruction_payload(tmp_path):
    idx = write(tmp_path, 7, _cfg())
    doc = json.loads(index_path(tmp_path, 7).read_text())
    assert doc["schema"] == 2 and is_sharded(doc)
    assert doc["counts"] == {"blocks": 3, "edges": 3, "instructions": 5,
                             "labels": 3}
    assert "blocks" not in doc and "edges" not in doc
    assert doc["limitations"] == ["a limitation"]
    assert idx["counts"] == doc["counts"]


def test_nothing_is_dropped_when_reading_it_all_back(tmp_path):
    original = _cfg()
    idx = write(tmp_path, 1, original)
    full = load_full(idx, tmp_path)
    assert len(full["blocks"]) == len(original["blocks"])
    assert sorted((e["from"], e["to"]) for e in full["edges"]) == \
        sorted((e["from"], e["to"]) for e in original["edges"])
    assert set(full["semantics"]["blocks"]) == set(original["semantics"]["blocks"])
    assert sum(len(b["instructions"]) for b in full["blocks"]) == \
        idx["counts"]["instructions"]


def test_one_function_slice_holds_its_blocks_and_out_edges(tmp_path):
    idx = write(tmp_path, 2, _cfg())
    one = read_function(idx, tmp_path, "0x1000")
    assert [b["start"] for b in one["blocks"]] == ["0x1000", "0x1010"]
    assert {(e["from"], e["to"]) for e in one["edges"]} == {
        ("0x1000", "0x1010"), ("0x1010", "0x2000")}
    assert set(one["labels"]) == {"0x1000", "0x1010"}
    assert read_function(idx, tmp_path, "0xDEAD") is None


def test_schema_one_artifact_still_loads(tmp_path):
    old = {"blocks": [{"start": "0x10", "end": "0x10", "instructions": []}],
           "edges": [], "functions": [{"va": "0x10", "blocks": ["0x10"]}],
           "semantics": {"blocks": {"0x10": {"title": "x"}}}}
    assert is_sharded(old) is False
    assert load_full(old, tmp_path) is old
    assert read_function(old, tmp_path, "0x10") is None


def test_index_is_far_smaller_than_the_inline_artifact(tmp_path):
    cfg = _cfg()
    write(tmp_path, 3, cfg)
    index_bytes = index_path(tmp_path, 3).stat().st_size
    inline = len(json.dumps(cfg, separators=(",", ":")).encode())
    assert index_bytes < inline
    assert shard_path(tmp_path, 3).exists()

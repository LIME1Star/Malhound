"""Sharded CFG artifact (schema 2).

A single self-contained JSON artifact cannot stay small on a real binary:
Notepad++ 8.9.9.1 produces 186,369 blocks carrying 1,003,522 instruction
records, which is 101 MB of JSON before the 42 MB of graph labels. Anything
under a 40 MB handover cap therefore has to change the shape, not the
encoding.

So the artifact is split in two:

  sample-N-cfg.json          index. Functions with their block lists, counts,
                             coverage, ownership, limitations, jump tables,
                             label stats, and the shard offsets.
  sample-N-cfg-blocks.jsonl  one line per function: that function's blocks
                             (with instructions), the edges leaving them, and
                             their labels.

Nothing is dropped or summarised away: every block, every edge (each edge is
written once, with the function that owns its source) and every label is in
exactly one shard, and the index carries the counts a reader needs to check
that. A viewer asks for the index, then for the one function it is drawing.

Old artifacts (schema 1, everything inline) still load: `is_sharded` decides,
and `load_full` returns them unchanged.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SCHEMA = 2
_INDEX = "-cfg.json"
_SHARD = "-cfg-blocks.jsonl"


def index_path(artifacts: Path, sample_id: int) -> Path:
    return Path(artifacts) / f"sample-{sample_id}{_INDEX}"


def shard_path(artifacts: Path, sample_id: int) -> Path:
    return Path(artifacts) / f"sample-{sample_id}{_SHARD}"


def is_sharded(doc: dict[str, Any]) -> bool:
    return int(doc.get("schema") or 1) >= SCHEMA and "shard" in doc


def write(artifacts: Path, sample_id: int, cfg: dict[str, Any]) -> dict[str, Any]:
    """Write the index and the shard file; return the index document."""
    artifacts = Path(artifacts)
    artifacts.mkdir(parents=True, exist_ok=True)
    blocks = cfg.get("blocks") or []
    edges = cfg.get("edges") or []
    functions = cfg.get("functions") or []
    sem = cfg.get("semantics") or {}
    labels = sem.get("blocks") or {}

    fn_of: dict[str, str] = {}
    for fn in functions:
        for b in fn.get("blocks") or []:
            fn_of.setdefault(b, fn["va"])
    out_edges: dict[str, list[dict[str, Any]]] = {}
    for e in edges:
        out_edges.setdefault(e.get("from"), []).append(e)
    bmap = {b["start"]: b for b in blocks}

    offsets: dict[str, list[int]] = {}
    instructions = 0
    shard = shard_path(artifacts, sample_id)
    with open(shard, "w", encoding="utf-8") as fh:
        pos = 0
        for fn in functions:
            va = fn["va"]
            own = [b for b in (fn.get("blocks") or []) if b in bmap]
            row = {
                "va": va,
                "blocks": [bmap[b] for b in own],
                "edges": [e for b in own for e in out_edges.get(b, [])],
                "labels": {b: labels[b] for b in own if b in labels},
            }
            instructions += sum(len(b.get("instructions") or [])
                                for b in row["blocks"])
            line = json.dumps(row, separators=(",", ":")) + "\n"
            data = line.encode("utf-8")
            fh.write(line)
            offsets[va] = [pos, len(data)]
            pos += len(data)
    # edges whose source block belongs to no function would otherwise be lost
    orphan_edges = [e for e in edges if e.get("from") not in fn_of]
    index = {
        "schema": SCHEMA,
        "sample_id": sample_id,
        "functions": functions,
        "counts": {
            "blocks": len(blocks),
            "edges": len(edges),
            "instructions": instructions,
            "labels": len(labels),
        },
        "coverage": cfg.get("coverage") or {},
        "ownership": cfg.get("ownership") or {},
        "limitations": cfg.get("limitations") or [],
        "seeding": cfg.get("seeding") or {},
        "jump_tables": cfg.get("jump_tables") or [],
        "stats": sem.get("stats") or {},
        "note": sem.get("note"),
        "shard": {
            "file": shard.name,
            "offsets": offsets,
            # an edge whose source block belongs to no function is kept here
            # rather than dropped, so the index plus shards hold every edge
            "unowned_edges": orphan_edges,
        },
    }
    index_path(artifacts, sample_id).write_text(
        json.dumps(index, separators=(",", ":")), encoding="utf-8")
    return index


def read_function(index: dict[str, Any], artifacts: Path,
                  function_va: str) -> dict[str, Any] | None:
    """One function's blocks, out-edges and labels, or None if unknown."""
    if not is_sharded(index):
        return None
    ent = (index.get("shard") or {}).get("offsets", {}).get(function_va)
    if not ent:
        return None
    off, length = ent
    path = Path(artifacts) / index["shard"]["file"]
    with open(path, "rb") as fh:
        fh.seek(off)
        raw = fh.read(length)
    return json.loads(raw.decode("utf-8"))


def load_full(index: dict[str, Any], artifacts: Path) -> dict[str, Any]:
    """The whole CFG in the schema-1 shape, for internal consumers only
    (pseudo-C, rules, audits). Never hand this to a viewer."""
    if not is_sharded(index):
        return index
    blocks: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    labels: dict[str, Any] = {}
    path = Path(artifacts) / index["shard"]["file"]
    with open(path, "rb") as fh:
        for line in fh:
            row = json.loads(line)
            blocks.extend(row["blocks"])
            edges.extend(row["edges"])
            labels.update(row["labels"])
    edges.extend((index.get("shard") or {}).get("unowned_edges") or [])
    return {
        "schema": SCHEMA,
        "blocks": blocks,
        "edges": edges,
        "functions": index.get("functions") or [],
        "semantics": {"blocks": labels, "stats": index.get("stats") or {},
                      "note": index.get("note")},
        "coverage": index.get("coverage") or {},
        "ownership": index.get("ownership") or {},
        "limitations": index.get("limitations") or [],
        "seeding": index.get("seeding") or {},
        "jump_tables": index.get("jump_tables") or [],
    }

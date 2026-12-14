#!/usr/bin/env python3
"""Compare block ownership against the PE `.pdata` function table.

`.pdata` is the x64 exception-handling table: one RUNTIME_FUNCTION record per
function that has unwind information. It is compiler-emitted **metadata**, not
ground truth: leaf functions often have no record at all, chained fragments
describe part of a function, and a record's range says where unwinding
applies, not where the code belongs. So this is an independent second opinion
on ownership, not an oracle.

For every block in a CFG artifact it reports:
  agree          the owning function's start equals the .pdata range's start
  owner_not_pdata  the owner is not a .pdata entry (heuristic or split start)
  range_mismatch  the block sits inside another function's .pdata range
  outside_pdata  the block is in no .pdata range (leaf, or not code)

Usage:
    ownership_vs_pdata.py --cfg sample-1-cfg.json --sample sample.exe
    ownership_vs_pdata.py --cfg a-cfg.json --sample a.exe --json out.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "orchestrator"))

UNW_FLAG_CHAININFO = 0x04


def pdata_entries(raw: bytes, structure: dict) -> tuple[list[tuple[int, int, bool]], int]:
    """[(begin_va, end_va, chained)] plus the image base."""
    base = int(structure.get("optional_header", {}).get("image_base", "0x0"), 16)
    secs = []
    for s in structure.get("sections", []):
        secs.append((s["name"].strip("\x00"), int(s["virtual_address"], 16),
                     int(s["raw_offset"], 16), int(s["raw_size"], 16)))
    pdata = next((s for s in secs if s[0] == ".pdata"), None)
    if pdata is None:
        return [], base
    _, va, off, size = pdata
    out = []
    for i in range(0, size - 11, 12):
        rec = raw[off + i:off + i + 12]
        if len(rec) < 12:
            break
        begin = int.from_bytes(rec[0:4], "little")
        end = int.from_bytes(rec[4:8], "little")
        unwind = int.from_bytes(rec[8:12], "little")
        if begin == 0 and end == 0:
            continue
        # flags live in the first byte of the unwind info
        chained = False
        uoff = None
        for name, sva, soff, ssize in secs:
            if sva <= unwind < sva + ssize:
                uoff = soff + unwind - sva
                break
        if uoff is not None and uoff + 4 <= len(raw):
            chained = bool(raw[uoff] & UNW_FLAG_CHAININFO)
        out.append((base + begin, base + end, chained))
    return out, base


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cfg", required=True)
    ap.add_argument("--sample", required=True)
    ap.add_argument("--json")
    args = ap.parse_args()

    from malhound.core import parse_pe

    raw = Path(args.sample).read_bytes()
    structure = parse_pe(raw).structure
    entries, base = pdata_entries(raw, structure)
    if not entries:
        print(f"{Path(args.sample).name}: no .pdata (not x64, or stripped)")
        return 0
    cfg = json.loads(Path(args.cfg).read_text(encoding="utf-8"))
    blocks = cfg["blocks"]
    fn_of: dict[str, str] = {}
    for fn in cfg["functions"]:
        for b in fn.get("blocks") or []:
            fn_of.setdefault(b, fn["va"])

    ranges = sorted(entries)
    starts = [r[0] for r in ranges]

    def containing(va: int):
        import bisect
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and ranges[i][0] <= va < ranges[i][1]:
            return ranges[i]
        return None

    counts = {"blocks": 0, "agree": 0, "owner_not_pdata": 0,
              "range_mismatch": 0, "outside_pdata": 0}
    mismatches = []
    pdata_starts = {r[0] for r in ranges}
    for b in blocks:
        va = int(b["start"], 16)
        owner = fn_of.get(b["start"])
        counts["blocks"] += 1
        rng = containing(va)
        if rng is None:
            counts["outside_pdata"] += 1
            continue
        if owner is None:
            counts["range_mismatch"] += 1
            mismatches.append({"block": b["start"], "owner": None,
                               "pdata_start": hex(rng[0])})
            continue
        ova = int(owner, 16)
        if ova == rng[0]:
            counts["agree"] += 1
        elif ova not in pdata_starts:
            counts["owner_not_pdata"] += 1
        else:
            counts["range_mismatch"] += 1
            if len(mismatches) < 20:
                mismatches.append({"block": b["start"], "owner": owner,
                                   "pdata_start": hex(rng[0]),
                                   "pdata_end": hex(rng[1])})
    n = max(counts["blocks"], 1)
    doc = {
        "sample": Path(args.sample).name,
        "pdata_records": len(entries),
        "pdata_chained_fragments": sum(1 for r in entries if r[2]),
        "functions_in_artifact": len(cfg["functions"]),
        **counts,
        "mismatch_rate": round(counts["range_mismatch"] / n, 5),
        "sample_mismatches": mismatches,
        "note": ".pdata is compiler-emitted unwind metadata, not ground truth: "
                "leaf functions often have no record, chained fragments cover "
                "part of a function, and a range says where unwinding applies. "
                "Disagreement is a prompt to look, not proof of a defect.",
    }
    print(json.dumps({k: v for k, v in doc.items()
                      if k != "sample_mismatches"}, indent=1))
    if args.json:
        Path(args.json).write_text(json.dumps(doc, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

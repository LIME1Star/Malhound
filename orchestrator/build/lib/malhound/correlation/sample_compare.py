"""Cross-sample comparison (review P10).

Compares samples inside an investigation over what was actually
recorded about them: imported DLLs, extracted strings, extracted IOCs
(static, runtime, dump), YARA matches and capability hits. A value is
reported when at least two compared samples share it, with the samples
named. Sharing a string, import or IOC is resemblance - shared
infrastructure or shared code is a hypothesis for the analyst, not a
conclusion this module draws.
"""
from __future__ import annotations

import json
from typing import Any

from ..db import Store

_MIN_STRING_LEN = 6
_STRING_CAP = 200  # shared strings reported per comparison


def _gather(store: Store, sample_id: int) -> dict[str, set]:
    feats: dict[str, set] = {"imports": set(), "strings": set(),
                             "yara": set(), "capabilities": set()}
    iocs: dict[str, set] = {}
    for f in store.findings_for(sample_id):
        kind, data = f["kind"], f["data"]
        if f["stage"] == "imports" and kind == "imported_dll":
            feats["imports"].add(str(data.get("dll", "")).lower())
        elif kind == "yara_matches":
            feats["yara"].update(m["rule"] for m in data.get("matches", []))
        elif kind == "capabilities":
            feats["capabilities"].update(
                c["capability"] for c in data.get("capabilities", []))
        elif kind in ("static_iocs", "runtime_iocs"):
            for cat, values in data.get("iocs", {}).items():
                iocs.setdefault(cat, set()).update(values)
        elif kind == "dump_yara_matches":
            feats["yara"].update(m["rule"] for m in data.get("matches", []))
    art = store.root / "artifacts" / f"sample-{sample_id}-strings.json"
    if art.exists():
        try:
            for s in json.loads(art.read_text(encoding="utf-8")):
                v = s.get("value", "")
                if len(v) >= _MIN_STRING_LEN:
                    feats["strings"].add(v)
        except (json.JSONDecodeError, OSError):
            pass  # a missing/corrupt artifact narrows coverage; the
                  # result names which samples had no string table
    feats["imports"].discard("")
    return {"features": feats, "iocs": iocs}


def compare_samples(store: Store, sample_ids: list[int]) -> dict[str, Any]:
    rows = store.db.execute(
        "SELECT id, sha256, file_name, investigation_id FROM samples"
        " WHERE id IN (%s)" % ",".join("?" * len(sample_ids)),
        tuple(sample_ids)).fetchall()
    found = {r["id"]: r for r in rows}
    missing = [s for s in sample_ids if s not in found]
    if missing:
        raise KeyError(f"no such sample(s): {missing}")

    gathered = {sid: _gather(store, sid) for sid in sample_ids}
    has_strings = {
        sid: (store.root / "artifacts" / f"sample-{sid}-strings.json").exists()
        for sid in sample_ids}

    def shared_values(getset, fold_case: bool = False):
        # Case folding: KERNEL32.DLL and kernel32.dll are the same value
        # to an analyst; matching folds case, display keeps the variant
        # from the lowest-numbered sample that carries it.
        owners: dict[str, dict] = {}
        for sid in sample_ids:
            for v in sorted(getset(gathered[sid])):
                key = v.lower() if fold_case else v
                entry = owners.setdefault(key, {"display": v, "sids": []})
                entry["sids"].append(sid)
        return sorted(
            ({"value": e["display"], "samples": e["sids"]}
             for e in owners.values() if len(e["sids"]) >= 2),
            key=lambda e: (e["value"].lower(), e["value"]))

    shared_strings = shared_values(lambda g: g["features"]["strings"],
                                   fold_case=True)
    shared_iocs: dict[str, list] = {}
    cats = sorted({c for g in gathered.values() for c in g["iocs"]})
    for cat in cats:
        entries = shared_values(lambda g, c=cat: g["iocs"].get(c, set()),
                                fold_case=True)
        if entries:
            shared_iocs[cat] = entries

    result = {
        "samples": [{"id": sid, "sha256": found[sid]["sha256"],
                     "file_name": found[sid]["file_name"]}
                    for sid in sample_ids],
        "shared_imports": shared_values(
            lambda g: g["features"]["imports"]),
        "shared_strings": shared_strings[:_STRING_CAP],
        "shared_strings_truncated": len(shared_strings) > _STRING_CAP,
        "shared_iocs": shared_iocs,
        "shared_yara_rules": shared_values(
            lambda g: g["features"]["yara"]),
        "shared_capabilities": shared_values(
            lambda g: g["features"]["capabilities"]),
        "string_table_missing_for": [sid for sid in sample_ids
                                     if not has_strings[sid]],
        "notes": [
            "a shared value means resemblance only; shared "
            "infrastructure or shared code is an analyst hypothesis, "
            "not a conclusion here",
            "comparison covers recorded analysis output; a sample that "
            "was never analyzed contributes nothing, and that is "
            "visible in string_table_missing_for",
            f"strings shorter than {_MIN_STRING_LEN} chars are excluded",
            "string and IOC matching is case-insensitive; the displayed "
            "spelling is the variant from the lowest-numbered sample "
            "carrying it",
        ],
    }

    for sid in sample_ids:
        store.add_finding(sid, "correlation", "cross_sample_compare",
                          result | {"compared_with": [s for s in sample_ids
                                                      if s != sid]})
    return result

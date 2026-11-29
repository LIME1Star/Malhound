"""Static-to-dynamic evidence relationships (PRD 11, P6).

Links runtime events from a dynamic run back to static findings of the
same sample: a path written at runtime that also appears in static
strings, an IP/domain contacted that static IOC extraction found, a
registry key touched that a static string mentioned.

A link means CO-OCCURRENCE ONLY: the same artifact was observed both in
static data and at runtime. It never proves the sample wrote that string
with that intent, and the recorded link says so. Links are findings
(stage 'correlation', kind 'static_dynamic_link'), not hypotheses - they
are mechanical matches, and mechanical matches are not analysis.
"""
from __future__ import annotations

import json
from typing import Any

from ..db import Store

# event category -> args keys we match against static string/IOC values
_EVENT_VALUE_KEYS = {
    "file": ("path", "filename", "name"),
    "registry": ("key", "path", "name"),
    "network": ("host", "ip", "domain", "url"),
    "process": ("image", "path", "cmdline"),
}

_MAX_VALUE_LEN = 260


def _static_values(store: Store, sample_id: int) -> dict[str, list[int]]:
    """value -> [finding ids] from static strings and IOC findings."""
    out: dict[str, list[int]] = {}
    for f in store.findings_for(sample_id):
        if f["stage"] not in ("strings", "iocs", "unpack", "memory"):
            continue
        data = f["data"] if isinstance(f["data"], dict) else {}
        texts: list[str] = []
        for key in ("recovered", "strings", "items"):
            items = data.get(key)
            if isinstance(items, list):
                for it in items:
                    if isinstance(it, str):
                        texts.append(it)
                    elif isinstance(it, dict):
                        v = it.get("value") or it.get("text")
                        if isinstance(v, str):
                            texts.append(v)
        iocs = data.get("iocs")
        if isinstance(iocs, dict):
            for vals in iocs.values():
                if isinstance(vals, list):
                    texts.extend(v for v in vals if isinstance(v, str))
        ioc_counts = data.get("ioc_counts")  # counts only: skip
        del ioc_counts
        for t in texts:
            if 3 <= len(t) <= _MAX_VALUE_LEN:
                out.setdefault(t, []).append(f["id"])
    return out


def _event_values(event: dict[str, Any]) -> list[str]:
    keys = _EVENT_VALUE_KEYS.get(event.get("category"), ())
    try:
        args = json.loads(event.get("args") or "{}")
    except (TypeError, ValueError):
        return []
    if not isinstance(args, dict):
        return []
    return [str(args[k]) for k in keys if isinstance(args.get(k), str)
            and 3 <= len(str(args[k])) <= _MAX_VALUE_LEN]


def link_run_evidence(store: Store, run_id: int) -> list[int]:
    """Record static-dynamic link findings for one run. Returns the new
    finding ids. An empty list is a real result: no co-occurrences."""
    run = store.db.execute(
        "SELECT sample_id FROM analysis_runs WHERE id=?",
        (run_id,)).fetchone()
    if not run:
        raise KeyError(f"no analysis run {run_id}")
    sample_id = run["sample_id"]
    static = _static_values(store, sample_id)
    events = store.db.execute(
        "SELECT * FROM runtime_events WHERE run_id=? AND status='collected'",
        (run_id,)).fetchall()
    # Only 'collected' events link: a partial/error event is already
    # admitting incomplete data, and linking on it would overstate it.
    created: list[int] = []
    seen: set[tuple[int, str]] = set()
    for ev in events:
        for value in _event_values(dict(ev)):
            for fid in static.get(value, []):
                key = (ev["id"], value)
                if key in seen:
                    continue
                seen.add(key)
                created.append(store.add_finding(
                    sample_id, "correlation", "static_dynamic_link", {
                        "run_id": run_id,
                        "event_id": ev["id"],
                        "static_finding_id": fid,
                        "category": ev["category"],
                        "operation": ev["operation"],
                        "value": value,
                        "meaning": "co-occurrence only: this value appears "
                                   "both in static findings and in this "
                                   "runtime event; the link is mechanical "
                                   "and is not evidence of intent",
                    }))
    return created

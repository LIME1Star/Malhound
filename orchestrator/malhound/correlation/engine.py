"""Behavioral correlation engine (PRD section 11).

Correlates static findings and runtime events into hypotheses. Rules:

  - every hypothesis carries a plain-language explanation, supporting
    evidence references, contradicting or missing evidence, its source
    (static | dynamic | correlated), and a confidence description with the
    basis stated;
  - an API import alone never proves behavior: import-only support caps
    confidence at low and always generates a "missing" evidence entry asking
    for runtime observation;
  - nothing is presented as confirmed; analysts confirm or reject.
"""
from __future__ import annotations

from typing import Any

from ..db import Store

# Behavior rules: hypothesis kind -> (imports that support it, runtime event
# categories that confirm-lean, plain explanation)
_RULES: dict[str, dict[str, Any]] = {
    "possible_network_communication": {
        "imports": {"ws2_32.dll", "wininet.dll", "winhttp.dll", "urlmon.dll"},
        "functions": {"connect", "send", "recv", "internetopena",
                      "internetopenw", "internetconnecta", "httpopenrequesta",
                      "socket", "wsastartup", "getaddrinfo", "urldownloadtofilea"},
        "event_categories": {"network"},
        "explanation": "The sample imports networking APIs and/or made network "
                       "connection attempts at runtime, which is consistent "
                       "with network communication.",
    },
    "possible_process_injection": {
        "imports": {"kernel32.dll", "ntdll.dll"},
        "functions": {"virtualallocex", "writeprocessmemory",
                      "createremotethread", "ntcreatethreadex",
                      "setthreadcontext", "queueuserapc"},
        "event_categories": {"memory", "process"},
        "explanation": "Cross-process memory and thread APIs were imported or "
                       "observed, a pattern consistent with process injection.",
    },
    "possible_persistence": {
        "imports": {"advapi32.dll", "kernel32.dll"},
        "functions": {"regsetvalueexa", "regsetvalueexw", "regcreatekeyexa",
                      "createservicea", "startservicea"},
        "event_categories": {"registry", "file"},
        "explanation": "Registry-write or service-creation capability and/or "
                       "activity is present, consistent with persistence "
                       "mechanisms.",
    },
    "possible_memory_manipulation": {
        "imports": {"kernel32.dll", "ntdll.dll"},
        "functions": {"virtualalloc", "virtualprotect", "virtualallocex",
                      "ntallocatevirtualmemory", "ntprotectvirtualmemory"},
        "event_categories": {"memory"},
        "explanation": "Memory allocation or protection-change capability "
                       "and/or activity is present.",
    },
    "possible_information_collection": {
        "imports": {"kernel32.dll", "advapi32.dll", "user32.dll"},
        "functions": {"getcomputernamea", "getusernamea", "getkeyboardstate",
                      "getforegoundwindow", "getforegroundwindow",
                      "getsysteminfo", "getversionexa", "regqueryvalueexa"},
        "event_categories": {"registry", "file"},
        "explanation": "System or user information gathering APIs were "
                       "imported or observed.",
    },
    "possible_file_modification": {
        "imports": {"kernel32.dll"},
        "functions": {"createfilea", "createfilew", "writefile",
                      "deletefilea", "movefilea", "copyfilea"},
        "event_categories": {"file"},
        "explanation": "File creation, write, move or delete capability "
                       "and/or activity is present.",
    },
    "possible_execution_or_process_discovery": {
        "imports": {"kernel32.dll", "ntdll.dll", "psapi.dll", "tlhelp32.dll"},
        "functions": {"createprocessa", "createprocessw", "shellexecutea",
                      "winexec", "createtoolhelp32snapshot", "process32first",
                      "enumprocesses", "openprocess"},
        "event_categories": {"process"},
        "explanation": "Process creation or enumeration capability and/or "
                       "activity is present.",
    },
}


def _gather_static(store: Store, sample_id: int) -> dict[str, set[str]]:
    dlls, funcs = set(), set()
    for f in store.findings_for(sample_id, "imports"):
        d = f["data"]
        if f["kind"] in ("imported_dll", "delay_imported_dll"):
            dlls.add(d.get("dll", "").lower())
            for fn in d.get("functions", []):
                if fn.get("name"):
                    funcs.add(fn["name"].lower())
    return {"dlls": dlls, "functions": funcs}


def _gather_dynamic(store: Store, sample_id: int) -> dict[str, int]:
    cats: dict[str, int] = {}
    rows = store.db.execute(
        """SELECT e.category, COUNT(*) AS n FROM runtime_events e
           JOIN analysis_runs r ON r.id = e.run_id
           WHERE r.sample_id=? AND e.status='collected'
           GROUP BY e.category""", (sample_id,)).fetchall()
    for r in rows:
        cats[r["category"]] = r["n"]
    return cats


def correlate_sample(store: Store, sample_id: int) -> list[int]:
    """Build hypotheses for one sample from its current static findings and
    runtime events. Returns the created hypothesis ids. Idempotent per kind:
    existing hypotheses of the same kind are left untouched."""
    static = _gather_static(store, sample_id)
    dynamic = _gather_dynamic(store, sample_id)
    existing = {h["kind"] for h in store.hypotheses_for(sample_id)}
    created: list[int] = []

    for kind, rule in _RULES.items():
        if kind in existing:
            continue
        hit_dlls = static["dlls"] & rule["imports"]
        hit_funcs = static["functions"] & rule["functions"]
        hit_events = {c: n for c, n in dynamic.items()
                      if c in rule["event_categories"]}
        if not hit_funcs and not hit_events:
            continue

        if hit_events and hit_funcs:
            source, confidence = "correlated", "medium"
            basis = ("Both static capability (imports) and runtime activity "
                     "were observed; instrumentation coverage is never "
                     "complete, so absence of further events is not evidence "
                     "of absence.")
        elif hit_events:
            source, confidence = "dynamic", "medium"
            basis = ("Based on observed runtime events only. Collection "
                     "coverage depends on architecture, privileges and "
                     "anti-instrumentation behavior.")
        else:
            source, confidence = "static", "low"
            basis = ("Based on imports only. An imported function is an "
                     "indicator: it does not show the function is ever "
                     "called or that the behavior occurs.")

        hid = store.add_hypothesis(
            sample_id, kind=kind, explanation=rule["explanation"],
            source=source, confidence=confidence, confidence_basis=basis)

        for f in store.findings_for(sample_id, "imports"):
            d = f["data"]
            if f["kind"] in ("imported_dll", "delay_imported_dll") and (
                    d.get("dll", "").lower() in hit_dlls):
                relevant = [fn for fn in d.get("functions", [])
                            if fn.get("name", "").lower() in hit_funcs]
                if relevant or d.get("dll", "").lower() in rule["imports"]:
                    store.add_evidence(
                        hid, direction="supporting", ref_type="finding",
                        ref_id=f["id"],
                        detail={"dll": d.get("dll"),
                                "functions": [fn.get("name") for fn in relevant]})
        for cat, n in hit_events.items():
            store.add_evidence(
                hid, direction="supporting", ref_type="runtime_event",
                ref_id=None,
                detail={"category": cat, "event_count": n})
        if not hit_events:
            store.add_evidence(
                hid, direction="missing", ref_type="runtime_event",
                ref_id=None,
                detail={"note": "No runtime run has observed this behavior; "
                                "dynamic confirmation is unavailable so far."})
        created.append(hid)
    return created

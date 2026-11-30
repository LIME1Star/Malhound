"""Behavioral correlation engine (PRD section 11).

Correlates static findings and runtime events into hypotheses. Rules:

  - every hypothesis carries a plain-language explanation, supporting
    evidence references, contradicting or missing evidence, its source
    (static | dynamic | correlated), and a confidence description with the
    basis stated;
  - an API import alone never proves behavior: import-only support is an
    indicator and always generates a "missing" evidence entry asking for
    runtime observation (MH1-EVD-001: indicator | corroborated | strong;
    corroborated and strong require observed runtime arguments matching a
    static indicator - see docs/CORRELATION-RULES.md);
  - nothing is presented as confirmed; analysts confirm or reject.
"""
from __future__ import annotations

import json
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


# Static capability rules (rules/capa) feed these hypothesis kinds. Namespace
# prefix -> (kind, explanation). Always source "static", confidence
# "indicator": a rule match on file content shows capability, not behavior.
_CAPABILITY_HYPOTHESES: list[tuple[tuple[str, ...], str, str]] = [
    (("anti-analysis/anti-debugging", "anti-analysis/anti-vm",
      "anti-analysis/anti-sandbox", "anti-analysis/anti-analysis-tools"),
     "possible_anti_analysis",
     "Static rules matched debugger, VM, sandbox or analysis-tool checks, "
     "consistent with code that tries to detect or avoid analysis."),
    (("defense-evasion/",),
     "possible_defense_evasion",
     "Static rules matched strings and APIs consistent with disabling or "
     "bypassing ETW, AMSI or API hooks."),
    (("data-manipulation/encryption", "anti-analysis/embedded-data",
      "linking/hashed-api", "communication/http"),
     "possible_embedded_payload",
     "Static rules matched an embedded high-entropy blob and, where a key "
     "sat next to it, a payload recovered by trial decryption. The payload "
     "was never executed."),
]


def _capability_hypotheses(store: Store, sample_id: int, dyn_run,
                           corr_run: int, existing: dict) -> list[int]:
    caps_f = [f for f in store.findings_for(sample_id, "rules")
              if f["kind"] == "capabilities"]
    if not caps_f:
        return []
    f = caps_f[-1]
    out: list[int] = []
    for prefixes, kind, explanation in _CAPABILITY_HYPOTHESES:
        hits = [c for c in f["data"].get("capabilities", [])
                if c.get("namespace", "").startswith(prefixes)]
        if not hits:
            continue
        names = sorted(c["capability"] for c in hits)
        basis = ("Rule match on static file content (capability rules: "
                 + "; ".join(names) + "). Shows the capability is present "
                 "in the file, not that it ran.")
        ev = [{"direction": "supporting", "ref_type": "finding",
               "ref_id": f["id"],
               "detail": {"capabilities": names,
                          "attck": sorted({a for c in hits
                                           for a in c.get("attck", [])})}}]
        if dyn_run is None:
            ev.append({"direction": "missing", "ref_type": "sample",
                       "ref_id": sample_id,
                       "detail": {"note": "No dynamic run has observed this "
                                          "sample; runtime confirmation is "
                                          "unavailable so far."}})
        else:
            ev.append({"direction": "missing", "ref_type": "analysis_run",
                       "ref_id": dyn_run,
                       "detail": {"note": "Static rule match only; run "
                                          f"#{dyn_run} was not matched "
                                          "against this capability."}})
        old = existing.get(kind)
        if old:
            same = (old["source"] == "static"
                    and old["confidence"] == "indicator"
                    and old["explanation"] == explanation
                    and old["confidence_basis"] == basis
                    and sorted((e["direction"], e["ref_type"],
                                json.dumps(e["ref_detail"], sort_keys=True))
                               for e in old.get("evidence", []))
                    == sorted((e["direction"], e["ref_type"],
                               json.dumps(e["detail"], sort_keys=True))
                              for e in ev))
            if same:
                out.append(old["id"])
                continue
            store.supersede_hypothesis(old["id"])
        hid = store.add_hypothesis(
            sample_id, kind=kind, explanation=explanation, source="static",
            confidence="indicator", confidence_basis=basis,
            state=old["state"] if old else "proposed",
            correlation_run_id=corr_run)
        for e in ev:
            store.add_evidence(hid, direction=e["direction"],
                               ref_type=e["ref_type"], ref_id=e["ref_id"],
                               detail=e["detail"])
        out.append(hid)
    return out


def _gather_static(store: Store, sample_id: int) -> dict[str, Any]:
    dlls, funcs = set(), set()
    for f in store.findings_for(sample_id, "imports"):
        d = f["data"]
        if f["kind"] in ("imported_dll", "delay_imported_dll"):
            dlls.add(d.get("dll", "").lower())
            for fn in d.get("functions", []):
                if fn.get("name"):
                    funcs.add(fn["name"].lower())
    # Static strings give correlation the concrete indicators (paths,
    # registry keys, URLs) that runtime arguments can be matched against.
    strings: set[str] = set()
    import json as _json
    for f in store.findings_for(sample_id, "strings"):
        if f["kind"] != "string_table":
            continue
        art = store.root / "artifacts" / f["data"].get("artifact", "")
        if art.is_file():
            try:
                for s in _json.loads(art.read_text(encoding="utf-8")):
                    v = s.get("value", "")
                    if len(v) >= 5:
                        strings.add(v.lower())
            except Exception:
                pass  # an unreadable artifact narrows matching, honestly
    return {"dlls": dlls, "functions": funcs, "strings": strings}


# Telemetry categories and the guest-agent hook functions that feed them
# (mirror of dynamic/agent.py; keep in sync). Used to tell "the hook was
# attached and saw nothing" apart from "the hook failed, so nothing
# could be seen" (MH1-EVD-003).
_HOOKS_BY_CATEGORY: dict[str, set[str]] = {
    "process": {"createprocessw", "createremotethread"},
    "file": {"createfilew", "writefile"},
    "memory": {"virtualalloc", "virtualprotect"},
    "registry": {"regsetvalueexw", "regcreatekeyexw"},
    "network": {"connect", "send"},
}


def _hook_coverage(store: Store, run_id: int,
                   categories: set[str]) -> tuple[set[str], set[str]]:
    """Split categories into (hook attached, hook failed) for one run,
    from its hook_summary agent event. Returns two empty sets when the
    run recorded no hook summary (hook state unknown)."""
    rows = store.db.execute(
        "SELECT args FROM runtime_events WHERE run_id=?"
        " AND operation='hook_summary'", (run_id,)).fetchall()
    if not rows:
        return set(), set()
    failed_fns: set[str] = set()
    for r in rows:
        try:
            args = json.loads(r["args"]) if isinstance(
                r["args"], str) else r["args"]
        except Exception:
            continue
        failed_fns |= {str(f).lower() for f in (args.get("failed") or [])}
    active: set[str] = set()
    failed: set[str] = set()
    for cat in categories:
        funcs = _HOOKS_BY_CATEGORY.get(cat)
        if not funcs:
            continue  # no hook mapping known: state stays unknown
        if funcs <= failed_fns:
            failed.add(cat)
        else:
            active.add(cat)
    return active, failed


def _gather_dynamic(store: Store, run_id: int) -> list[dict[str, Any]]:
    """Collected runtime events of exactly one run (MH1-EVD-005: runs
    are never merged; two runs are compared only through the explicit
    diff feature)."""
    rows = store.db.execute(
        """SELECT e.id, e.run_id, e.category, e.args FROM runtime_events e
           WHERE e.run_id=? AND e.status='collected'
           ORDER BY e.id""", (run_id,)).fetchall()
    return [dict(r) for r in rows]


def _event_arg_strings(event: dict[str, Any]) -> set[str]:
    import json as _json
    try:
        args = _json.loads(event["args"]) if isinstance(
            event["args"], str) else event["args"]
    except Exception:
        return set()
    out: set[str] = set()

    def walk(v: Any) -> None:
        if isinstance(v, str) and len(v) >= 5:
            out.add(v.lower())
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, (list, tuple)):
            for x in v:
                walk(x)

    walk(args)
    return out


def correlate_sample(store: Store, sample_id: int,
                     run_id: int | None = None) -> list[int]:
    """Build or refresh hypotheses for one sample from its current static
    findings and the runtime events of ONE dynamic run. Returns the
    active hypothesis ids.

    MH1-EVD-005: correlation is scoped to a single dynamic run. With
    run_id=None the latest completed dynamic run is used; an explicit
    run_id must belong to this sample. Events from other runs never
    leak in, so hypotheses built from run A are unaffected by run B.

    MH1-EVD-001: matching is argument-aware. A static import alone is an
    indicator; a runtime event only raises confidence when its observed
    arguments match a static indicator (same key / path / address). An
    event in a related category whose arguments match nothing stays an
    indicator (X-8).

    MH1-EVD-002: every evidence row references a real record. Runtime
    support cites actual event rows; "missing" evidence cites the
    latest dynamic run that was searched (analysis_run), or the sample
    itself when no run exists.

    MH1-EVD-004: re-correlation runs under a new correlation_run_id.
    A hypothesis whose content changed supersedes the old version (kept
    with superseded=1); an analyst-set state (confirmed / rejected /
    needs_investigation) is carried to the new version.
    """
    static = _gather_static(store, sample_id)
    if run_id is None:
        row = store.db.execute(
            "SELECT id FROM analysis_runs WHERE sample_id=?"
            " AND kind='dynamic' AND status='completed'"
            " ORDER BY id DESC LIMIT 1", (sample_id,)).fetchone()
        dyn_run = int(row["id"]) if row else None
    else:
        row = store.db.execute(
            "SELECT id FROM analysis_runs WHERE id=? AND sample_id=?"
            " AND kind='dynamic'", (run_id, sample_id)).fetchone()
        if row is None:
            raise ValueError(
                f"no dynamic run {run_id} for sample {sample_id}")
        dyn_run = run_id
    events = _gather_dynamic(store, dyn_run) if dyn_run is not None else []
    existing = {h["kind"]: h
                for h in store.hypotheses_for(sample_id)}
    corr_run = store.begin_run(sample_id, "correlation")
    active: list[int] = []

    for kind, rule in _RULES.items():
        hit_funcs = static["functions"] & rule["functions"]
        cat_events = [e for e in events
                      if e["category"] in rule["event_categories"]]
        if not hit_funcs and not cat_events:
            continue

        # Argument-aware matching: an observed event corroborates the
        # static indicator only when one of its arguments appears in the
        # sample's static strings (same key / path / address).
        matched: list[tuple[dict[str, Any], str]] = []
        for e in cat_events:
            overlap = _event_arg_strings(e) & static["strings"]
            if overlap:
                matched.append((e, sorted(overlap)[0]))
        matched_values = {m[1] for m in matched}

        if len(matched_values) >= 2:
            confidence = "strong"
        elif len(matched_values) == 1:
            confidence = "corroborated"
        else:
            confidence = "indicator"

        if matched:
            source = "correlated" if hit_funcs else "dynamic"
            basis = (f"{len(matched)} observed event(s) carry arguments "
                     f"matching the sample's static strings "
                     f"({', '.join(sorted(matched_values)[:3])}); coverage "
                     f"is never complete, so absence of further events is "
                     f"not evidence of absence.")
        elif cat_events:
            source = "correlated" if hit_funcs else "dynamic"
            basis = ("Runtime events occurred in a related category, but "
                     "none of their arguments match a static indicator, "
                     "so this stays an indicator (argument-aware rule "
                     "MH1-EVD-001).")
        else:
            source = "static"
            basis = ("Based on imports only. An imported function is an "
                     "indicator: it does not show the function is ever "
                     "called or that the behavior occurs.")

        old = existing.get(kind)
        old_state = old["state"] if old else "proposed"
        carried_state = (old_state if old_state != "proposed"
                         else "proposed")

        # Build the desired evidence set first so unchanged hypotheses
        # are left untouched (no churn on identical re-correlation).
        desired_ev: list[dict[str, Any]] = []
        for f in store.findings_for(sample_id, "imports"):
            d = f["data"]
            if f["kind"] in ("imported_dll", "delay_imported_dll") and (
                    d.get("dll", "").lower() in rule["imports"]):
                relevant = [fn for fn in d.get("functions", [])
                            if fn.get("name", "").lower() in hit_funcs]
                # A DLL row with zero relevant functions contributed
                # nothing to this hypothesis; citing it as supporting
                # evidence would be noise.
                if relevant:
                    desired_ev.append({
                        "direction": "supporting", "ref_type": "finding",
                        "ref_id": f["id"],
                        "detail": {"dll": d.get("dll"),
                                   "functions": [fn.get("name")
                                                 for fn in relevant]}})
        for e, arg in matched:
            desired_ev.append({
                "direction": "supporting", "ref_type": "runtime_event",
                "ref_id": e["id"],
                "detail": {"category": e["category"],
                           "matched_argument": arg,
                           "run_id": e["run_id"]}})
        if not matched and cat_events:
            for e in cat_events[:3]:
                desired_ev.append({
                    "direction": "supporting", "ref_type": "runtime_event",
                    "ref_id": e["id"],
                    "detail": {"category": e["category"],
                               "matched_argument": None,
                               "run_id": e["run_id"],
                               "note": "category matches the rule but no "
                                       "observed argument matches a static "
                                       "indicator"}})
        if not cat_events:
            # MH1-EVD-003: an attached hook that observed nothing counts
            # against the static indicator (contradicting, scoped to this
            # run); a failed hook means the behavior was never observable
            # (missing, with the limitation stated).
            active_hooks, failed_hooks = (
                _hook_coverage(store, dyn_run, rule["event_categories"])
                if dyn_run is not None else (set(), set()))
            if dyn_run is not None and active_hooks:
                desired_ev.append({
                    "direction": "contradicting",
                    "ref_type": "analysis_run",
                    "ref_id": dyn_run,
                    "detail": {
                        "note": f"In run #{dyn_run}, "
                                f"{', '.join(sorted(active_hooks))} "
                                "telemetry was attached and observed no "
                                "events in this rule's categories. This "
                                "counts against the indicator within this "
                                "run only: collection coverage is never "
                                "complete, so it does not disprove the "
                                "behavior.",
                        "categories_observed_empty": sorted(active_hooks)}})
            if dyn_run is not None and failed_hooks:
                desired_ev.append({
                    "direction": "missing", "ref_type": "analysis_run",
                    "ref_id": dyn_run,
                    "detail": {
                        "note": f"In run #{dyn_run} the hooks for "
                                f"{', '.join(sorted(failed_hooks))} failed "
                                "to attach, so this behavior was not "
                                "observable in that run.",
                        "categories_unobservable": sorted(failed_hooks)}})
            if dyn_run is not None and not active_hooks and not failed_hooks:
                desired_ev.append({
                    "direction": "missing", "ref_type": "analysis_run",
                    "ref_id": dyn_run,
                    "detail": {"note": f"Dynamic run #{dyn_run} (the run "
                                       "this correlation is scoped to) "
                                       "observed no events in this rule's "
                                       "categories; collection coverage is "
                                       "never complete."}})
            if dyn_run is None:
                desired_ev.append({
                    "direction": "missing", "ref_type": "sample",
                    "ref_id": sample_id,
                    "detail": {"note": "No dynamic run has observed this "
                                       "sample; runtime confirmation is "
                                       "unavailable so far."}})

        def signature(h: dict[str, Any]) -> tuple:
            return (h["source"], h["confidence"], h["explanation"],
                    tuple(sorted(
                        (e["direction"], e["ref_type"],
                         json.dumps(e["ref_detail"], sort_keys=True))
                        for e in h.get("evidence", []))))

        if old and signature(old) == (
                source, confidence, rule["explanation"],
                tuple(sorted(
                    (e["direction"], e["ref_type"],
                     json.dumps(e["detail"], sort_keys=True))
                    for e in desired_ev))):
            active.append(old["id"])
            continue

        if old:
            store.supersede_hypothesis(old["id"])
        hid = store.add_hypothesis(
            sample_id, kind=kind, explanation=rule["explanation"],
            source=source, confidence=confidence, confidence_basis=basis,
            state=carried_state, correlation_run_id=corr_run)
        for ev in desired_ev:
            store.add_evidence(
                hid, direction=ev["direction"], ref_type=ev["ref_type"],
                ref_id=ev["ref_id"], detail=ev["detail"])
        active.append(hid)

    active.extend(_capability_hypotheses(store, sample_id, dyn_run,
                                         corr_run, existing))
    store.end_run(corr_run, "completed")
    return active

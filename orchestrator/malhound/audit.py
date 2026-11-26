"""Claims audit (M6 complement): provenance coverage per sample.

Other tools assert; MALHOUND measures. For every sample in an
investigation the audit answers three questions with data, not
adjectives:

1. Coverage: which expected analysis stages actually produced
   findings, which failed, which never ran.
2. Provenance: how much of what is recorded about the sample is
   tool-generated static observation, tool-generated runtime evidence,
   or analyst-authored conclusion.
3. Claims state: hypotheses by proposed / confirmed / rejected /
   needs_investigation - confirmed claims are the analyst's, and the
   audit says so.

No score is computed from absence: a stage that never ran lowers
coverage, it is never assumed to have passed.
"""
from __future__ import annotations

from typing import Any

from .db import Store

EXPECTED_STATIC_STAGES = [
    ("structure", "PE structure parse"),
    ("imports", "import/export indexing"),
    ("strings", "string extraction"),
    ("iocs", "indicator extraction"),
    ("entropy", "entropy analysis"),
    ("disasm", "disassembly"),
    ("rules", "rule matching"),
]

_RUNTIME_KIND_PREFIXES = ("runtime_", "run_", "behavior")


def audit_investigation(store: Store, inv_id: int) -> dict[str, Any]:
    inv = next((i for i in store.list_investigations() if i["id"] == inv_id),
               None)
    if not inv:
        raise KeyError(f"no investigation {inv_id}")
    samples = []
    for s in store.list_samples(inv_id):
        sid = s["id"]
        findings = store.findings_for(sid)
        present = {f["stage"] for f in findings}
        kinds = {f["kind"] for f in findings}

        coverage = []
        for stage, label in EXPECTED_STATIC_STAGES:
            if stage in present:
                state = "present"
            elif s["analysis_status"] == "static_failed_not_pe":
                state = "not_applicable_not_pe"
            else:
                state = "missing"
            coverage.append({"stage": stage, "label": label,
                             "state": state})
        # pseudoc is a kind under the disasm stage
        coverage.append({
            "stage": "pseudoc", "label": "pseudo-C lifting",
            "state": "present" if "pseudoc" in kinds else
                     ("not_applicable_not_pe"
                      if s["analysis_status"] == "static_failed_not_pe"
                      else "missing")})

        runs = store.db.execute(
            "SELECT status, count(*) c FROM analysis_runs"
            " WHERE sample_id=? GROUP BY status", (sid,)).fetchall()
        run_states = {r["status"]: r["c"] for r in runs}
        dynamic_state = ("present" if run_states.get("completed") else
                         "attempted_no_completion" if run_states else
                         "never_run")

        static_claims = sum(
            1 for f in findings
            if not f["kind"].startswith(_RUNTIME_KIND_PREFIXES))
        runtime_claims = len(findings) - static_claims
        annotations = store.annotations_for("sample", sid)
        hypos = store.hypotheses_for(sid)
        states: dict[str, int] = {}
        for h in hypos:
            states[h["state"]] = states.get(h["state"], 0) + 1

        present_n = sum(1 for c in coverage if c["state"] == "present")
        applicable_n = sum(1 for c in coverage
                           if c["state"] != "not_applicable_not_pe")
        samples.append({
            "sample_id": sid,
            "file_name": s["file_name"],
            "coverage": coverage,
            "coverage_ratio": round(present_n / applicable_n, 3)
                              if applicable_n else None,
            "dynamic_evidence": dynamic_state,
            "run_states": run_states,
            "claims": {
                "tool_static_findings": static_claims,
                "tool_runtime_findings": runtime_claims,
                "analyst_annotations": len(annotations),
            },
            "hypotheses_by_state": states,
        })
    return {
        "tool": "MALHOUND claims audit",
        "investigation": inv["name"],
        "samples": samples,
        "note": ("Coverage counts stages with recorded findings. "
                 "Dynamic evidence says whether completed runs exist. "
                 "Confirmed hypotheses are analyst conclusions; "
                 "everything else is tool-generated observation."),
    }

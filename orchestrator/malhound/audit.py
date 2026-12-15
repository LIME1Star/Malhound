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


ELF_STAGES = [
    ("structure", "ELF structure parse"),
    ("imports", "dynamic symbol indexing"),
    ("strings", "string extraction"),
    ("iocs", "indicator extraction"),
    ("entropy", "entropy analysis"),
    ("disasm", "disassembly"),
    ("rules", "rule matching"),
]
GENERIC_STAGES = [
    ("structure", "structure parse"),
    ("strings", "string extraction"),
    ("iocs", "indicator extraction"),
    ("entropy", "entropy analysis"),
]
# Stages with no implementation for that file type: shown, never scored.
UNSUPPORTED = {
    "unknown": [],
}
# Stages that exist for a file type but are not at parity with the PE path.
# Shown with their real state and a reason; never scored as present (which
# would overstate them) and never scored as absent (which would hide them).
EXPERIMENTAL = {
    "elf": [(
        "pseudoc", "pseudo-C lifting (heuristic)",
        "Lifts the linear listing. Function boundaries come from call "
        "targets, not from a recursive CFG, so a lifted function can mix "
        "blocks, stop early or leave blocks unassigned. Experimental: not "
        "PE parity, and not a reconstruction of the original source.")],
    "unknown": [],
}
DECLINE_KINDS = {"unsupported_file"}


def _stage_state(stage: str, findings: list, present: set,
                 kinds: set) -> str:
    """present: produced real results. ran_declined: the stage ran and
    said it could not analyse the file. missing: nothing recorded."""
    if stage == "structure":
        if kinds & {"pe_structure", "elf_structure", "deb_package"}:
            return "present"
        if kinds & DECLINE_KINDS:
            return "ran_declined"
        return "missing"
    if stage == "disasm":
        for f in findings:
            if f["kind"] == "disassembly_listing" and \
                    f["data"].get("count", 0) > 0:
                return "present"
        for f in findings:
            if f["kind"] == "cfg_summary":
                # A cfg_summary finding is written even when the CFG is
                # empty (a declined architecture, or a file with no
                # decodable code). Only real coverage means the stage
                # produced results (decision report F5).
                cov = f["data"].get("coverage") or {}
                if cov.get("reached_bytes", 0) > 0:
                    return "present"
                return "ran_declined"
        if kinds & {"disassembly_summary", "disassembly_listing"}:
            return "ran_declined"
        return "missing"
    if stage == "graph_labels":
        for f in findings:
            if f["kind"] == "graph_labels":
                return "present" if f["data"].get("available") \
                    else "ran_declined"
        return "missing"
    return "present" if stage in present else "missing"


def _coverage(s, findings, present, kinds):
    ftype = s["detected_type"]
    if ftype == "elf":
        stages = ELF_STAGES
    elif ftype == "pe" or s["analysis_status"] == "static_failed_not_pe":
        stages = [(st, lb) for st, lb in EXPECTED_STATIC_STAGES]
        stages.append(("graph_labels", "graph labels"))
        stages.append(("pseudoc", "pseudo-C lifting"))
    else:
        stages = GENERIC_STAGES
    out = []
    for stage, label in stages:
        if stage == "pseudoc":
            state = "present" if "pseudoc" in kinds else "missing"
        else:
            state = _stage_state(stage, findings, present, kinds)
        out.append({"stage": stage, "label": label, "state": state})
    for stage, label in UNSUPPORTED.get(ftype, []):
        out.append({"stage": stage, "label": label,
                    "state": "unsupported_for_type"})
    for stage, label, note in EXPERIMENTAL.get(ftype, []):
        out.append({"stage": stage, "label": label,
                    "state": "experimental_for_type",
                    "ran": stage in kinds, "note": note})
    return out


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

        coverage = _coverage(s, findings, present, kinds)

        runs = store.db.execute(
            "SELECT status, count(*) c FROM analysis_runs"
            " WHERE sample_id=? AND kind='dynamic' GROUP BY status",
            (sid,)).fetchall()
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
        # Declined, not-attempted, unsupported and experimental stages stay
        # out of the denominator: a stage that ran but produced nothing is
        # not coverage, a stage with no implementation is not a gap the
        # sample caused, and an experimental stage is neither.
        applicable_n = sum(1 for c in coverage
                           if c["state"] not in ("unsupported_for_type",
                                                 "experimental_for_type"))
        samples.append({
            "sample_id": sid,
            "file_name": s["file_name"],
            "coverage": coverage,
            "file_type": s["detected_type"],
            "scored_stages": applicable_n,
            "present_stages": present_n,
            "unsupported_stage_count": sum(
                1 for c in coverage if c["state"] == "unsupported_for_type"),
            "experimental_stage_count": sum(
                1 for c in coverage if c["state"] == "experimental_for_type"),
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

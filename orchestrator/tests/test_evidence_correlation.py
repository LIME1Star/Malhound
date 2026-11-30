"""MH1-EVD-001/002/004: argument-aware confidence, resolvable evidence
references, and re-correlation that supersedes stale versions while
preserving analyst states."""
from __future__ import annotations

import json
import threading

import pytest

from malhound.correlation.engine import correlate_sample
from malhound.db import Store
from malhound.jobs import JobContext
from malhound.analysis.static_analysis import run_static_analysis
from malhound.samples import import_sample
from tests.test_disasm_correlation import CODE, make_pe_with_code


@pytest.fixture()
def analyzed(tmp_path):
    store = Store(tmp_path / "data")
    pe = make_pe_with_code(tmp_path / "persist.exe", CODE,
                           [("ADVAPI32.dll", "RegSetValueExA")])
    inv = store.create_investigation("case")
    sid = import_sample(store, inv, pe)
    ctx = JobContext(store, store.job_create("static", "sample", sid),
                     threading.Event())
    run_static_analysis(store, ctx, sid)
    yield store, sid
    store.close()


def _completed_run_with_events(store, sid, events):
    rid = store.db.execute(
        "INSERT INTO analysis_runs (sample_id, vm_profile, status)"
        " VALUES (?, 'win10-analysis', 'completed')", (sid,)).lastrowid
    for category, operation, args in events:
        store.db.execute(
            "INSERT INTO runtime_events (run_id, ts, category, operation,"
            " args, status) VALUES (?, 1.0, ?, ?, ?, 'collected')",
            (rid, category, operation, json.dumps(args)))
    store.db.commit()
    return rid



def _add_static_strings(store, sid, values):
    """Append strings to the artifact the run's strings stage recorded,
    so correlation sees them through the production gather path."""
    finding = [f for f in store.findings_for(sid, "strings")
               if f["kind"] == "string_table"][0]
    art = store.root / "artifacts" / finding["data"]["artifact"]
    rows = json.loads(art.read_text(encoding="utf-8"))
    rows.extend({"value": v, "offset": 0, "encoding": "ascii",
                 "classification": "other"} for v in values)
    art.write_text(json.dumps(rows), encoding="utf-8")

def _hyp(store, sid, kind="possible_persistence"):
    return [h for h in store.hypotheses_for(sid) if h["kind"] == kind]


def test_x8_unrelated_event_stays_indicator(analyzed):
    """The X-8 input: 1 import + 1 unrelated file event -> indicator."""
    store, sid = analyzed
    _completed_run_with_events(store, sid, [
        ("file", "CreateFileA", {"path": "C:\\Windows\\Temp\\unrelated.log"})])
    correlate_sample(store, sid)
    hyps = _hyp(store, sid)
    assert hyps and hyps[0]["confidence"] == "indicator"


def test_matching_arguments_escalate(analyzed):
    """A runtime event whose argument appears in the sample's static
    strings corroborates; two distinct matched arguments are strong."""
    store, sid = analyzed
    # Static strings that the runtime events will match.
    _add_static_strings(store, sid,
                        ["Software\\BadCo\\Run", "C:\\badco\\svc.exe"])
    _completed_run_with_events(store, sid, [
        ("registry", "RegSetValueExA",
         {"key": "Software\\BadCo\\Run", "value": "svc"})])
    correlate_sample(store, sid)
    h = _hyp(store, sid)[0]
    assert h["confidence"] == "corroborated"
    assert "software\\badco\\run" in h["confidence_basis"]  # matched values are normalized to lowercase

    # A second distinct matched argument escalates to strong, but only
    # within ONE run (EVD-005): the events must live in the same run.
    _completed_run_with_events(store, sid, [
        ("registry", "RegSetValueExA",
         {"key": "Software\\BadCo\\Run", "value": "svc"}),
        ("file", "CreateFileA", {"path": "C:\\badco\\svc.exe"})])
    correlate_sample(store, sid)
    h = _hyp(store, sid)[0]
    assert h["confidence"] == "strong"


def test_all_evidence_refs_resolve(analyzed):
    """EVD-002: 100% of evidence rows reference an existing record."""
    store, sid = analyzed
    _completed_run_with_events(store, sid, [
        ("file", "CreateFileA", {"path": "C:\\x\\y.exe"})])
    correlate_sample(store, sid)
    checked = 0
    for h in store.hypotheses_for(sid):
        for e in h["evidence"]:
            checked += 1
            assert e["ref_type"] and e["ref_id"] is not None
            table = {"finding": "findings",
                     "runtime_event": "runtime_events",
                     "analysis_run": "analysis_runs",
                     "sample": "samples"}[e["ref_type"]]
            row = store.db.execute(
                f"SELECT 1 FROM {table} WHERE id=?",
                (e["ref_id"],)).fetchone()
            assert row is not None, f"dangling evidence ref {e}"
    assert checked > 0


def test_recorrelation_supersedes_and_preserves_analyst_state(analyzed):
    """EVD-004: correlate -> events arrive -> correlate: the confidence
    moves, the old version stays as superseded, and a confirmed
    hypothesis stays confirmed."""
    store, sid = analyzed
    correlate_sample(store, sid)
    first = _hyp(store, sid)[0]
    assert first["confidence"] == "indicator"
    store.set_hypothesis_state(first["id"], "confirmed")

    _add_static_strings(store, sid, ["Software\\BadCo\\Run"])
    _completed_run_with_events(store, sid, [
        ("registry", "RegSetValueExA", {"key": "Software\\BadCo\\Run"})])
    correlate_sample(store, sid)

    current = _hyp(store, sid)[0]
    assert current["id"] != first["id"], "a new version must be created"
    assert current["confidence"] == "corroborated"
    assert current["state"] == "confirmed", "analyst state is carried"
    assert current["correlation_run_id"] is not None
    old = [h for h in store.hypotheses_for(sid, include_superseded=True)
           if h["id"] == first["id"]][0]
    assert old["superseded"] == 1


def test_identical_recorrelation_creates_no_new_version(analyzed):
    store, sid = analyzed
    correlate_sample(store, sid)
    correlate_sample(store, sid)
    assert len(store.hypotheses_for(sid, include_superseded=True)) == 1


def test_correlation_scoped_to_one_run(analyzed):
    """EVD-005: correlation reads exactly one dynamic run. A matching
    event in run B must not corroborate hypotheses scoped to run A;
    an explicit run_id for another sample is refused."""
    store, sid = analyzed
    _add_static_strings(store, sid, ["Software\\BadCo\\Run"])
    run_a = _completed_run_with_events(store, sid, [])
    run_b = _completed_run_with_events(store, sid, [
        ("registry", "RegSetValueExA",
         {"key": "Software\\BadCo\\Run", "value": "svc"})])

    correlate_sample(store, sid, run_id=run_a)
    h = _hyp(store, sid)[0]
    assert h["confidence"] == "indicator", \
        "run B events must not leak into a run A correlation"
    assert all(
        e["ref_type"] != "runtime_event" for e in h["evidence"]), \
        "run A has no events, so no runtime_event evidence may be cited"

    # Default scope is the latest completed run (run B): corroborated.
    correlate_sample(store, sid)
    h = _hyp(store, sid)[0]
    assert h["confidence"] == "corroborated"

    # Scoping back to run A re-evaluates against run A only.
    correlate_sample(store, sid, run_id=run_a)
    h = _hyp(store, sid)[0]
    assert h["confidence"] == "indicator"

    with pytest.raises(ValueError):
        correlate_sample(store, sid, run_id=999999)


def _hook_summary(store, rid, attached=10, failed=()):
    store.db.execute(
        "INSERT INTO runtime_events (run_id, ts, category, operation,"
        " args, status) VALUES (?, 0.5, 'agent', 'hook_summary', ?,"
        " 'collected')",
        (rid, json.dumps({"attached": attached, "failed": list(failed)})))
    store.db.commit()


def test_active_hook_with_zero_events_contradicts(analyzed):
    """EVD-003: a completed run whose registry hook attached and which
    observed no registry events adds a contradicting (in-this-run)
    evidence row to the persistence hypothesis, with the telemetry
    caveat stated."""
    store, sid = analyzed
    rid = _completed_run_with_events(store, sid, [])
    _hook_summary(store, rid)
    correlate_sample(store, sid)
    h = _hyp(store, sid)[0]
    contra = [e for e in h["evidence"] if e["direction"] == "contradicting"]
    assert contra, "expected contradicting evidence"
    assert contra[0]["ref_type"] == "analysis_run"
    assert contra[0]["ref_id"] == rid
    assert "registry" in contra[0]["ref_detail"]["categories_observed_empty"]
    assert "never complete" in contra[0]["ref_detail"]["note"]
    # confidence is unchanged: contradicting-in-this-run informs the
    # analyst, it does not auto-demote the hypothesis
    assert h["confidence"] == "indicator"


def test_failed_hook_shows_limitation_not_contradiction(analyzed):
    """EVD-003: with the registry hooks failed, no contradicting row is
    emitted; a missing row states the collection failure instead."""
    store, sid = analyzed
    rid = _completed_run_with_events(store, sid, [])
    _hook_summary(store, rid, attached=8,
                  failed=["RegSetValueExW", "RegCreateKeyExW"])
    correlate_sample(store, sid)
    h = _hyp(store, sid)[0]
    # persistence spans registry + file: the failed registry hooks give
    # a missing row, while the attached file hook still contradicts.
    contra = [e for e in h["evidence"] if e["direction"] == "contradicting"]
    assert contra and \
        contra[0]["ref_detail"]["categories_observed_empty"] == ["file"]
    missing = [e for e in h["evidence"] if e["direction"] == "missing"]
    assert missing and "failed to attach" in missing[0]["ref_detail"]["note"]
    assert missing[0]["ref_detail"]["categories_unobservable"] == ["registry"]


def test_no_hook_summary_keeps_plain_missing(analyzed):
    """EVD-003: a run without a hook summary cannot prove its hooks were
    active, so empty categories stay a plain missing row."""
    store, sid = analyzed
    rid = _completed_run_with_events(store, sid, [])
    correlate_sample(store, sid)
    h = _hyp(store, sid)[0]
    assert not [e for e in h["evidence"] if e["direction"] == "contradicting"]
    missing = [e for e in h["evidence"] if e["direction"] == "missing"]
    assert missing and missing[0]["ref_id"] == rid

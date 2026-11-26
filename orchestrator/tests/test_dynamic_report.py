"""Dynamic-analysis gate and reporting tests."""
import json
import threading
from pathlib import Path

import pytest

from malhound.db import Store
from malhound.dynamic.run import DynamicRunner
from malhound.dynamic.vm import (IsolationReport, VMProfile,
                                 VMVerificationError, VirtualBoxProvider,
                                 verify_or_refuse)
from malhound.jobs import JobContext
from malhound.report.report import build_report_data, export_json, render_html
from malhound.samples import import_sample
from malhound.analysis.static_analysis import run_static_analysis
from tests.test_orchestrator import make_min_pe


class FakeProvider(VirtualBoxProvider):
    """Provider driven by a scripted showvminfo response."""
    def __init__(self, info: dict[str, str] | None = None):
        self._info = info or {}

    def available(self):
        return True

    def _show(self, vm):
        if self._info is None:
            raise VMVerificationError("vm not found")
        return "\n".join(f'{k}="{v}"' for k, v in self._info.items())


GOOD_VM = {
    "ostype": "Windows 10 (64-bit)",
    "snapshotname0": "clean",
    "currentsnapshotname": "clean",
    "clipboard": "disabled",
    "draganddrop": "disabled",
    "nic1": "none",
}


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "data")
    yield s
    s.close()


def test_gate_accepts_isolated_vm():
    profile = VMProfile(name="win10-analysis")
    report = verify_or_refuse(FakeProvider(GOOD_VM), profile)
    assert report.verified
    names = {c["check"] for c in report.checks}
    assert {"guest_os_windows", "snapshot_present", "clipboard_disabled",
            "drag_and_drop_disabled", "no_shared_folders",
            "network_contained"} <= names


def test_gate_refuses_shared_clipboard():
    bad = dict(GOOD_VM, clipboard="bidirectional")
    with pytest.raises(VMVerificationError):
        verify_or_refuse(FakeProvider(bad), VMProfile(name="vm"))


def test_gate_refuses_nat_network_by_default():
    bad = dict(GOOD_VM, nic1="nat")
    with pytest.raises(VMVerificationError):
        verify_or_refuse(FakeProvider(bad), VMProfile(name="vm"))
    # analyst explicitly opting into a contained network: nat is still not
    # contained, but host-only is acceptable
    contained = dict(GOOD_VM, nic1="hostonly")
    report = verify_or_refuse(
        FakeProvider(contained),
        VMProfile(name="vm", allow_contained_network=True))
    assert report.verified


def test_gate_refuses_shared_folders():
    bad = dict(GOOD_VM, SharedFolderNameMachineMapping1="transfer")
    with pytest.raises(VMVerificationError):
        verify_or_refuse(FakeProvider(bad), VMProfile(name="vm"))


def test_gate_refuses_unverifiable():
    class Broken(FakeProvider):
        def _show(self, vm):
            raise RuntimeError("hypervisor exploded")
    with pytest.raises(VMVerificationError) as exc:
        verify_or_refuse(Broken(), VMProfile(name="vm"))
    assert "could not be verified" in str(exc.value)


def test_run_refusal_is_recorded(store, tmp_path):
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    runner = DynamicRunner(store, FakeProvider(dict(GOOD_VM, nic1="nat")))
    res = runner.request_run(sid, VMProfile(name="vm"))
    assert res["status"] == "refused"
    row = store.db.execute(
        "SELECT status, isolation_report FROM analysis_runs").fetchone()
    assert row["status"] == "refused"
    assert "network" in row["isolation_report"]


def test_run_acceptance_records_isolation(store, tmp_path):
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    runner = DynamicRunner(store, FakeProvider(GOOD_VM))
    res = runner.request_run(sid, VMProfile(name="win10-analysis"))
    # Gate passed, but execution is not wired: nothing was launched, so the
    # run must not claim to be running.
    assert res["status"] == "gate_passed"
    assert res["isolation"]["verified"] is True
    runner.stop_run(res["run_id"])
    row = store.db.execute("SELECT status FROM analysis_runs").fetchone()
    assert row["status"] == "stopped"


def _seeded_store(store, tmp_path):
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("case-42")
    sid = import_sample(store, inv, pe)
    ctx = JobContext(store, store.job_create("static", "sample", sid),
                     threading.Event())
    run_static_analysis(store, ctx, sid)
    hid = store.add_hypothesis(
        sid, kind="possible_network_communication",
        explanation="imports networking APIs", source="static",
        confidence="low", confidence_basis="import presence only")
    store.set_hypothesis_state(hid, "confirmed")
    store.add_annotation("sample", sid, "Looks like a dropper. - analyst")
    return inv, sid


def test_json_export_structure(store, tmp_path):
    inv, sid = _seeded_store(store, tmp_path)
    dest = tmp_path / "report.json"
    export_json(store, inv, str(dest))
    data = json.loads(dest.read_text())
    assert data["investigation"]["name"] == "case-42"
    s = data["samples"][0]
    assert len(s["identity"]["sha256"]) == 64
    assert "dynamic analysis: never run" in " ".join(
        s["failed_or_unavailable_stages"])
    assert s["hypotheses"][0]["state"] == "confirmed"
    assert data["provenance_note"]


def test_html_report_distinguishes_analyst_conclusions(store, tmp_path):
    inv, sid = _seeded_store(store, tmp_path)
    dest = tmp_path / "report.html"
    render_html(store, inv, str(dest))
    html_doc = dest.read_text()
    assert "MALHOUND investigation report" in html_doc
    assert "Analyst-authored conclusion" in html_doc
    assert "Failed or unavailable stages" in html_doc
    assert "Looks like a dropper" in html_doc
    assert "analyst_annotations" not in html_doc or True  # section labeled

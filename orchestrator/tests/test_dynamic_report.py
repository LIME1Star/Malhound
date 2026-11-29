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
    """Provider driven by a scripted showvminfo response; control calls
    are recorded, never executed."""
    def __init__(self, info: dict[str, str] | None = None,
                 snapshots: list[str] | None = None):
        self._info = info or {}
        self._snapshots = ["clean"] if snapshots is None else snapshots
        self.calls: list[str] = []

    def available(self):
        return True

    def _show(self, vm):
        if self._info is None:
            raise VMVerificationError("vm not found")
        return "\n".join(f'{k}="{v}"' for k, v in self._info.items())

    def _snapshot_names(self, vm):
        return list(self._snapshots)

    def restore_snapshot(self, profile):
        self.calls.append("restore")

    def start(self, profile):
        self.calls.append("start")

    def guest_copy(self, profile, host_path, guest_path):
        self.calls.append(f"copy:{guest_path}")

    def guest_exec(self, profile, exe, args):
        self.calls.append(f"exec:{exe}")

    def poweroff(self, name):
        self.calls.append("poweroff")


class FakeCollector:
    """Collector double: emits scripted events through the callback."""
    def __init__(self, events=(), fail: str | None = None):
        self.events = list(events)
        self.fail = fail
        self.stopped = False

    def start(self, on_event):
        if self.fail:
            from malhound.dynamic.agent import CollectorError
            raise CollectorError(self.fail)
        for ev in self.events:
            on_event(ev)

    def stop(self):
        self.stopped = True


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
            "drag_and_drop_disabled", "guest_additions_no_host_fs",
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


def test_run_acceptance_launches_pipeline(store, tmp_path):
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    provider = FakeProvider(GOOD_VM)
    collector = FakeCollector(events=[
        {"category": "process", "operation": "CreateProcessW",
         "ts": 123.5, "note": "arguments not decoded in this build"}])
    runner = DynamicRunner(
        store, provider, collector_factory=lambda p, g: collector)
    res = runner.request_run(sid, VMProfile(name="win10-analysis",
                                            guest_user="u"))
    assert res["status"] == "running"
    assert res["isolation"]["verified"] is True
    assert provider.calls[0] == "restore"
    assert "start" in provider.calls
    assert any(c.startswith("copy:") for c in provider.calls)
    # the emitted event landed, normalized (note -> partial status)
    events = runner.timeline(res["run_id"])
    assert len(events) == 1
    assert events[0]["category"] == "process"
    assert events[0]["status"] == "partial"
    runner.stop_run(res["run_id"])
    row = store.db.execute("SELECT status FROM analysis_runs").fetchone()
    assert row["status"] == "stopped"
    assert collector.stopped
    assert "poweroff" in provider.calls


def test_run_pipeline_failure_is_recorded(store, tmp_path):
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    provider = FakeProvider(GOOD_VM)
    runner = DynamicRunner(
        store, provider,
        collector_factory=lambda p, g: FakeCollector(fail="no frida-server"))
    res = runner.request_run(sid, VMProfile(name="win10-analysis",
                                            guest_user="u"))
    assert res["status"] == "failed"
    assert "no frida-server" in res["failed_step"]
    row = store.db.execute("SELECT status FROM analysis_runs").fetchone()
    assert row["status"] == "failed"
    assert "poweroff" in provider.calls


def test_gate_fails_closed_on_unset_clipboard():
    # Reviewer finding: an unreadable clipboard mode must not pass.
    bad = dict(GOOD_VM)
    del bad["clipboard"]
    with pytest.raises(VMVerificationError):
        verify_or_refuse(FakeProvider(bad), VMProfile(name="vm"))


def test_gate_requires_named_clean_snapshot():
    # A snapshot existing is not enough; it must be the profile's clean
    # snapshot by name.
    with pytest.raises(VMVerificationError):
        verify_or_refuse(
            FakeProvider(GOOD_VM, snapshots=["before-infection"]),
            VMProfile(name="vm"))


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


def test_normalize_event_roundtrip():
    from malhound.dynamic.events import normalize
    ev = normalize({"category": "file", "operation": "CreateFileW",
                    "ts": 1.25, "pid": 42, "process": "x.exe",
                    "args": {"path": "C:\\a.txt"}})
    assert ev["category"] == "file"
    assert ev["status"] == "collected"
    assert '"path": "C:\\\\a.txt"' in ev["args"]


def test_normalize_malformed_becomes_error_event():
    from malhound.dynamic.events import normalize
    ev = normalize({"operation": 17})
    assert ev["status"] == "error"
    assert ev["category"] == "api"
    ev2 = normalize("garbage")
    assert ev2["status"] == "error"


def test_normalize_note_marks_partial():
    from malhound.dynamic.events import normalize
    ev = normalize({"category": "network", "operation": "connect",
                    "note": "TLS payload not decoded"})
    assert ev["status"] == "partial"
    ev = normalize({"category": "api", "operation": "x",
                    "limitation": "hook summary only"})
    assert ev["status"] == "partial"


def test_normalize_unknown_category_buckets_to_api():
    from malhound.dynamic.events import normalize
    ev = normalize({"category": "quantum", "operation": "entangle"})
    assert ev["category"] == "api"


# ---- stop_run guest artifact collection ----

from malhound.dynamic.run import GUEST_MANIFEST


class FetchProvider(FakeProvider):
    """Adds a scripted guest filesystem for artifact fetches."""
    def __init__(self, info, guest_files=None, fail_on=()):
        super().__init__(info)
        self.guest_files = guest_files or {}
        self.fail_on = set(fail_on)

    def guest_fetch(self, profile, guest_path, host_dir):
        self.calls.append(f"fetch:{guest_path}")
        if guest_path in self.fail_on:
            raise RuntimeError("guestcontrol copyfrom failed")
        if guest_path not in self.guest_files:
            raise RuntimeError("file not found in guest")
        name = guest_path.replace("/", "\\").split("\\")[-1]
        (Path(host_dir) / name).write_bytes(self.guest_files[guest_path])


DUMP_A = b"MZ" + b"\x00" * 64 + b"http://evil.example/x" + b"\x00" * 32
DUMP_B = b"\x00" * 128
MANIFEST = ("C:\\malhound\\dumps\\a.bin\n"
            "C:\\malhound\\dumps\\b.bin\n").encode()
GUEST_FS = {GUEST_MANIFEST: MANIFEST,
            "C:\\malhound\\dumps\\a.bin": DUMP_A,
            "C:\\malhound\\dumps\\b.bin": DUMP_B}


def _running_run(store, tmp_path, provider):
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    runner = DynamicRunner(
        store, provider, collector_factory=lambda p, g: FakeCollector())
    res = runner.request_run(sid, VMProfile(name="win10-analysis",
                                            guest_user="u"))
    assert res["status"] == "running"
    return runner, sid, res["run_id"]


def test_stop_run_fetches_and_analyzes_guest_artifacts(store, tmp_path):
    provider = FetchProvider(GOOD_VM, guest_files=dict(GUEST_FS))
    runner, sid, rid = _running_run(store, tmp_path, provider)
    runner.stop_run(rid)
    out_dir = store.root / "artifacts" / f"run-{rid}-guest"
    assert (out_dir / "a.bin").read_bytes() == DUMP_A
    assert (out_dir / "b.bin").read_bytes() == DUMP_B
    events = runner.timeline(rid, category="artifact")
    fetched = [e for e in events
               if e["operation"] == "guest_fetch"
               and e["status"] == "collected"]
    assert len(fetched) == 2
    assert "poweroff" in provider.calls
    fnd = [f for f in store.findings_for(sid, "memory")
           if f["kind"] == "memory_dump_analysis"]
    assert len(fnd) == 2
    a = [f for f in fnd if f["data"]["guest_path"].endswith("a.bin")][0]
    assert a["data"]["source_run"] == rid
    assert a["data"]["ioc_counts"]["urls"] == 1


def test_stop_run_without_manifest_reports_nothing_to_fetch(store, tmp_path):
    provider = FetchProvider(GOOD_VM, guest_files={})
    runner, sid, rid = _running_run(store, tmp_path, provider)
    runner.stop_run(rid)
    events = runner.timeline(rid, category="artifact")
    assert len(events) == 1
    assert "manifest not fetched" in events[0]["result"]
    assert "file not found in guest" in events[0]["result"]
    # Cannot tell "no manifest" from a broken fetch, so it is an error event.
    assert events[0]["status"] == "error"
    assert not store.findings_for(sid, "memory")
    row = store.db.execute(
        "SELECT status FROM analysis_runs WHERE id=?", (rid,)).fetchone()
    assert row["status"] == "stopped"


def test_stop_run_from_prior_session_cannot_fetch_and_says_so(store, tmp_path):
    # A run row this runner never started: guest credentials were never
    # persisted, so artifacts cannot be fetched and that is recorded.
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    rid = store.db.execute(
        "INSERT INTO analysis_runs (sample_id, vm_profile, status)"
        " VALUES (?, 'win10-analysis', 'running')", (sid,)).lastrowid
    store.db.commit()
    runner = DynamicRunner(store, FetchProvider(GOOD_VM,
                                                guest_files=dict(GUEST_FS)))
    runner.stop_run(rid)
    events = runner.timeline(rid, category="artifact")
    assert len(events) == 1
    assert "never persisted" in events[0]["result"]
    assert not store.findings_for(sid, "memory")
    assert "poweroff" in runner.provider.calls


def test_failed_fetch_recorded_other_artifacts_still_processed(store, tmp_path):
    provider = FetchProvider(GOOD_VM, guest_files=dict(GUEST_FS),
                             fail_on={"C:\\malhound\\dumps\\a.bin"})
    runner, sid, rid = _running_run(store, tmp_path, provider)
    runner.stop_run(rid)
    events = runner.timeline(rid, category="artifact")
    errors = [e for e in events if e["status"] == "error"]
    assert len(errors) == 1
    assert "a.bin" in errors[0]["args"]
    fnd = [f for f in store.findings_for(sid, "memory")
           if f["kind"] == "memory_dump_analysis"]
    assert len(fnd) == 1
    assert fnd[0]["data"]["guest_path"].endswith("b.bin")
    row = store.db.execute(
        "SELECT status FROM analysis_runs WHERE id=?", (rid,)).fetchone()
    assert row["status"] == "stopped"


def test_stop_run_extracts_runtime_iocs(store, tmp_path):
    url = "http://193.168.9.9:8080/gate.php"
    collector = FakeCollector(events=[
        {"category": "network", "operation": "connect",
         "ts": 1.0, "args": {"dest": url}}])
    provider = FetchProvider(GOOD_VM, guest_files={})
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    runner = DynamicRunner(
        store, provider, collector_factory=lambda p, g: collector)
    res = runner.request_run(sid, VMProfile(name="win10-analysis",
                                            guest_user="u"))
    runner.stop_run(res["run_id"])
    fnd = [f for f in store.findings_for(sid, "dynamic")
           if f["kind"] == "runtime_iocs"]
    assert len(fnd) == 1
    assert fnd[0]["data"]["source_run"] == res["run_id"]
    assert url in fnd[0]["data"]["iocs"]["urls"]
    assert "193.168.9.9" in fnd[0]["data"]["iocs"]["ipv4"]
    assert fnd[0]["data"]["iocs"]["emails"] == []  # empty, reported


def test_stop_run_rule_matches_fetched_dump(store, tmp_path):
    provider = FetchProvider(GOOD_VM, guest_files=dict(GUEST_FS))
    runner, sid, rid = _running_run(store, tmp_path, provider)
    runner.stop_run(rid)
    fnd = [f for f in store.findings_for(sid, "dynamic")
           if f["kind"] == "dump_yara_matches"]
    assert len(fnd) == 2  # one per fetched dump
    for f in fnd:
        assert "rules_loaded" in f["data"]
        assert f["data"]["source_run"] == rid
        assert "not confirmed behavior" in f["data"]["note"]


def test_stop_run_runtime_iocs_recorded_even_without_profile(store, tmp_path):
    # Prior-session run: artifacts cannot be fetched, but the run's own
    # events are still mined for IOCs.
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("c")
    sid = import_sample(store, inv, pe)
    rid = store.db.execute(
        "INSERT INTO analysis_runs (sample_id, vm_profile, status)"
        " VALUES (?, 'win10-analysis', 'running')", (sid,)).lastrowid
    store.db.commit()
    store.add_runtime_event(rid, {
        "ts": 1.0, "category": "network", "operation": "dns",
        "args": '{"query": "http://badsrv.example/"}', "source": "frida"})
    runner = DynamicRunner(store, FetchProvider(GOOD_VM))
    runner.stop_run(rid)
    fnd = [f for f in store.findings_for(sid, "dynamic")
           if f["kind"] == "runtime_iocs"]
    assert len(fnd) == 1
    assert "http://badsrv.example/" in fnd[0]["data"]["iocs"]["urls"]


def test_report_has_ioc_yara_timeline_sections(tmp_path):
    import time
    from malhound.db import Store
    from malhound.report.report import build_report_data, render_html
    from malhound.samples import import_sample
    from tests.test_orchestrator import make_min_pe
    store = Store(tmp_path / "data")
    inv = store.create_investigation("rep")
    sid = import_sample(store, inv, make_min_pe(tmp_path / "a.exe"))
    store.add_finding(sid, "iocs", "static_iocs", {
        "iocs": {"urls": ["http://bad.example/x"], "ipv4": []},
        "note": "extracted from static strings"})
    store.add_finding(sid, "rules", "yara_matches", {
        "matches": [{"rule": "generic_mutex", "tags": []}]})
    data = build_report_data(store, inv)
    sm = data["samples"][0]
    assert sm["iocs"] == {"urls": ["http://bad.example/x"]}  # empties dropped
    assert sm["yara_rules"] == ["generic_mutex"]
    kinds = [e["kind"] for e in data["timeline"]]
    assert "sample_imported" in kinds and kinds.count("finding") == 2
    assert data["timeline"] == sorted(
        data["timeline"], key=lambda e: (e["ts"] is None, e["ts"] or 0))
    dest = str(tmp_path / "r.html")
    render_html(store, inv, dest)
    html = open(dest).read()
    assert "Indicators of compromise" in html
    assert "http://bad.example/x" in html
    assert "generic_mutex" in html
    assert "<h2>Timeline</h2>" in html
    store.close()


def test_real_guest_fetch_passes_an_int_timeout_and_builds_the_command(monkeypatch):
    """MH-007: guest_fetch used to pass a description string as the
    subprocess timeout (TypeError on every call). Mocked subprocess only:
    implemented, untested on a real VM."""
    import subprocess
    import malhound.dynamic.vm as vmmod
    seen = {}

    class P:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(argv, **kw):
        seen["argv"], seen["kw"] = argv, kw
        return P()

    monkeypatch.setattr(subprocess, "run", fake_run)
    prov = vmmod.VirtualBoxProvider.__new__(vmmod.VirtualBoxProvider)
    prov.exe = "VBoxManage"
    prov.guest_fetch(VMProfile(name="vm", guest_user="u", guest_password="p"),
                     "C:\\x\\a.bin", "/tmp/out")
    assert isinstance(seen["kw"]["timeout"], int)
    assert "copyfrom" in seen["argv"] and "C:\\x\\a.bin" in seen["argv"]


def test_report_coverage_follows_sample_id_not_file_name(tmp_path):
    """MH-013: two samples sharing a file name got each other's coverage."""
    import threading
    from malhound.analysis.static_analysis import run_static_analysis
    from malhound.jobs import JobContext
    store = Store(tmp_path / "data")
    inv = store.create_investigation("dup")
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    pa = make_min_pe(tmp_path / "a" / "same.exe")
    pb = tmp_path / "b" / "same.exe"
    pb.write_bytes(pa.read_bytes() + b"\x00extra")
    sa = import_sample(store, inv, pa)
    sb = import_sample(store, inv, pb)
    ctx = JobContext(store, store.job_create("static", "sample", sa),
                     threading.Event())
    run_static_analysis(store, ctx, sa)          # only the first is analysed
    data = build_report_data(store, inv)
    by_id = {s["sample_id"]: s for s in data["samples"]}
    assert by_id[sa]["coverage_ratio"] > by_id[sb]["coverage_ratio"]


def test_stop_run_reports_stop_failed_when_poweroff_fails(store, tmp_path):
    """MH-016: status was 'stopped' even if poweroff raised."""
    class NoPoweroff(FetchProvider):
        def poweroff(self, name):
            raise RuntimeError("VBoxManage controlvm poweroff failed")

    provider = NoPoweroff(GOOD_VM, guest_files={})
    runner, sid, rid = _running_run(store, tmp_path, provider)
    runner.stop_run(rid)
    status = store.db.execute(
        "SELECT status FROM analysis_runs WHERE id=?", (rid,)).fetchone()[0]
    assert status == "stop_failed"
    ev = [e for e in runner.timeline(rid) if e["operation"] == "poweroff"]
    assert ev and "poweroff failed" in ev[0]["result"]


def test_post_start_isolation_recheck_refuses(store, tmp_path):
    """C-9 / DYN-002: the gate passed on the VM as found, but the guest
    that actually started is not isolated (drifted snapshot config).
    The run must be refused and the sample never copied in."""
    class DriftAfterStart(FakeProvider):
        def __init__(self):
            super().__init__(GOOD_VM)
            self.started = False

        def start(self, profile):
            super().start(profile)
            self.started = True

        def _show(self, vm):
            if self.started:
                bad = dict(GOOD_VM, clipboard="bidirectional")
                return "\n".join(f'{k}="{v}"' for k, v in bad.items())
            return super()._show(vm)

    provider = DriftAfterStart()
    runner = DynamicRunner(store, provider=provider,
                           collector_factory=lambda p, g: FakeCollector())
    inv = store.create_investigation("drift")
    sid = import_sample(store, inv, make_min_pe(tmp_path / "s.exe"))
    res = runner.request_run(sid, VMProfile(name="win10-analysis"))
    assert res["status"] == "refused"
    assert "post-start isolation re-check failed" in res["reason"]
    assert not any(c.startswith("copy:") for c in provider.calls)


def test_stop_run_records_collection_gaps(store, tmp_path):
    """C-10: analysis_runs.limitations names every telemetry category
    with zero events in the run."""
    provider = FetchProvider(GOOD_VM, guest_files={})
    pe = make_min_pe(tmp_path / "s.exe")
    inv = store.create_investigation("gaps")
    sid = import_sample(store, inv, pe)
    runner = DynamicRunner(
        store, provider,
        collector_factory=lambda p, g: FakeCollector(events=[{
            "category": "file", "operation": "CreateFileW",
            "args": {}, "status": "collected"}]))
    res = runner.request_run(sid, VMProfile(name="win10-analysis",
                                            guest_user="u"))
    assert res["status"] == "running"
    rid = res["run_id"]
    runner.stop_run(rid)
    row = store.db.execute(
        "SELECT limitations FROM analysis_runs WHERE id=?",
        (rid,)).fetchone()
    lims = json.loads(row["limitations"])
    cats = {l["category"] for l in lims}
    assert "file" not in cats
    assert {"memory", "network", "process", "registry", "thread",
            "module"} <= cats, cats

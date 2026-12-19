"""A scripted provider must never produce a record that reads as a real run.

The smoke-test doubles in malhound.dynamic.fakes let CI drive a full dynamic
run without a VirtualBox host. Their isolation checks describe a guest they
were told about, not one a hypervisor reported, so every report they build
carries "scripted": true and the run it lands on is labelled as scripted in
the app (gui/src/views/RuntimeWorkspace.tsx).
"""
import json

from malhound.db import Store
from malhound.dynamic.fakes import SmokeFakeCollector, SmokeFakeProvider
from malhound.dynamic.run import DynamicRunner
from malhound.dynamic.vm import IsolationReport, VMProfile, verify_or_refuse


def test_a_report_from_a_real_provider_keeps_its_shape():
    rep = IsolationReport(vm_name="win10-analysis")
    rep.add("guest_os_windows", True, "guest OS type: Windows 10 (64-bit)")
    out = json.loads(rep.to_json())
    assert out["verified"] is True
    assert "scripted" not in out
    assert "scripted_note" not in out


def test_the_scripted_provider_marks_the_report_it_produces():
    rep = verify_or_refuse(SmokeFakeProvider(),
                           VMProfile(name="win10-analysis",
                                     guest_user="analyst"))
    out = json.loads(rep.to_json())
    assert out["verified"] is True
    assert out["scripted"] is True
    assert "test double" in out["scripted_note"]


def test_a_scripted_run_records_that_it_was_scripted(tmp_path):
    store = Store(tmp_path / "data")
    try:
        inv = store.create_investigation("scripted")
        sid = store.add_sample(inv, sha256="0" * 64, md5="0" * 32,
                               sha1="0" * 40, size=4, file_name="s.exe",
                               stored_path="samples/" + "0" * 64,
                               detected_type="pe")
        runner = DynamicRunner(
            store, provider=SmokeFakeProvider(),
            collector_factory=lambda profile, guest_path:
                SmokeFakeCollector())
        res = runner.request_run(sid, VMProfile(name="win10-analysis",
                                                guest_user="analyst"))
        assert res["status"] == "running", res
        row = store.db.execute(
            "SELECT isolation_report FROM analysis_runs WHERE id=?",
            (res["run_id"],)).fetchone()
        report = json.loads(row["isolation_report"])
        assert report["verified"] is True
        assert report["scripted"] is True
    finally:
        store.close()

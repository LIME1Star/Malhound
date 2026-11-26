"""Tests for the operator-facing VM lifecycle validation script."""
from malhound.dynamic.vm import VMProfile, VMVerificationError
from malhound.scripts.validate_vm_lifecycle import validate_lifecycle
from tests.test_dynamic_report import FakeProvider, GOOD_VM


def test_lifecycle_full_pass():
    provider = FakeProvider(GOOD_VM)
    profile = VMProfile(name="win10-analysis", guest_user="analyst")
    result = validate_lifecycle(provider, profile)
    assert result["ok"] is True
    steps = [s["step"] for s in result["steps"]]
    assert steps == ["provider_available", "isolation_gate",
                     "restore_snapshot", "start_vm",
                     "guest_control_probe", "guest_copy_probe",
                     "poweroff", "final_restore"]
    assert all(s["ok"] for s in result["steps"])
    # the VM was powered off and restored at the end
    assert "poweroff" in provider.calls
    assert provider.calls.count("restore") == 2


def test_lifecycle_stops_at_gate_refusal():
    bad = dict(GOOD_VM, clipboard="bidirectional")
    result = validate_lifecycle(FakeProvider(bad), VMProfile(name="vm"))
    assert result["ok"] is False
    steps = [s["step"] for s in result["steps"]]
    assert steps == ["provider_available", "isolation_gate"]
    assert result["steps"][-1]["ok"] is False


def test_lifecycle_reports_start_failure_and_skips_cleanup():
    class StartFails(FakeProvider):
        def start(self, profile):
            raise VMVerificationError("startvm failed: powering off")

    provider = StartFails(GOOD_VM)
    result = validate_lifecycle(provider, VMProfile(name="vm"))
    assert result["ok"] is False
    assert result["steps"][-1]["step"] == "start_vm"
    # never started, so no poweroff/final restore attempted
    assert "poweroff" not in provider.calls


def test_lifecycle_guest_probe_failure_still_cleans_up():
    class ExecFails(FakeProvider):
        def guest_exec(self, profile, exe, args):
            raise VMVerificationError("guest control not ready")

    provider = ExecFails(GOOD_VM)
    result = validate_lifecycle(
        provider, VMProfile(name="vm", guest_user="analyst"))
    assert result["ok"] is False
    assert result["steps"][4]["step"] == "guest_control_probe"
    assert result["steps"][4]["ok"] is False
    # the VM WAS started, so cleanup must still run
    assert "poweroff" in provider.calls
    assert provider.calls.count("restore") == 2


def test_lifecycle_no_guest_user_marks_probe_failed():
    provider = FakeProvider(GOOD_VM)
    result = validate_lifecycle(provider, VMProfile(name="vm"))
    assert result["ok"] is False
    probe = next(s for s in result["steps"]
                 if s["step"] == "guest_control_probe")
    assert probe["ok"] is False
    assert "guest_user" in probe["detail"]


def test_lifecycle_frida_probe_unreachable():
    provider = FakeProvider(GOOD_VM)
    profile = VMProfile(name="vm", guest_user="analyst",
                        frida_address="127.0.0.1:1")
    result = validate_lifecycle(provider, profile, frida_probe=True)
    probe = next(s for s in result["steps"] if s["step"] == "frida_probe")
    assert probe["ok"] is False
    assert result["ok"] is False


def test_lifecycle_frida_probe_requested_without_address():
    provider = FakeProvider(GOOD_VM)
    result = validate_lifecycle(provider, VMProfile(name="vm",
                                                    guest_user="u"),
                                frida_probe=True)
    probe = next(s for s in result["steps"] if s["step"] == "frida_probe")
    assert probe["ok"] is False
    assert "frida_address is unset" in probe["detail"]

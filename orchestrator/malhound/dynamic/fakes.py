"""Scripted fake VM provider and collector - SMOKE-TEST HOOK ONLY.

These fakes exist so the packaging smoke test (scripts/smoke_test.py)
can drive the frozen binary through a full dynamic run in CI, where no
VirtualBox VM exists. They are activated only when the environment
variable MALHOUND_SMOKE_FAKE_VM=1 is set (see cli.ServeContext); with
the variable unset the real VirtualBox provider and Frida collector are
always used. They never touch a hypervisor, a guest or the network,
and every isolation report they produce is marked "scripted": true so
the run it appears on is labelled as scripted in the app.
"""
from __future__ import annotations

from typing import Any

from .vm import IsolationReport, VMProfile, VirtualBoxProvider

FAKE_VM_INFO = {
    "ostype": "Windows 10 (64-bit)",
    "snapshotname0": "clean",
    "currentsnapshotname": "clean",
    "clipboard": "disabled",
    "draganddrop": "disabled",
    "nic1": "none",
}

FAKE_EVENTS: list[dict[str, Any]] = [
    {"ts": 0, "process": "sample.exe", "thread": 1, "category": "file",
     "operation": "CreateFileW", "args": {"path": "C:\\malhound\\note.txt"},
     "result": "0", "status": "collected"},
    {"ts": 0, "process": "sample.exe", "thread": 1, "category": "registry",
     "operation": "RegSetValueExW", "args": {"key": "HKCU\\Software\\X"},
     "result": "0", "status": "collected"},
    {"ts": 0, "process": "sample.exe", "thread": 1, "category": "network",
     "operation": "connect", "args": {"addr": "10.0.0.9:4444"},
     "result": "0", "status": "collected"},
]


class SmokeFakeProvider(VirtualBoxProvider):
    """Provider driven by a scripted showvminfo response describing an
    isolated Windows guest; control calls are no-ops.

    SCRIPTED marks every isolation report built from this provider (see
    verify_or_refuse), so a run it produced is labelled as scripted in
    the run record and in the app instead of reading as a real VM run."""

    SCRIPTED = True

    def available(self) -> bool:
        return True

    def _show(self, vm: str) -> str:
        return "\n".join(f'{k}="{v}"' for k, v in FAKE_VM_INFO.items())

    def _snapshot_names(self, vm: str) -> list[str]:
        return ["clean"]

    def restore_snapshot(self, profile: VMProfile) -> None:  # no-op
        pass

    def start(self, profile: VMProfile) -> None:  # no-op
        pass

    def guest_copy(self, profile: VMProfile, host_path: str,
                   guest_path: str) -> None:  # no-op
        pass

    def poweroff(self, name: str) -> None:  # no-op
        pass


class SmokeFakeCollector:
    """Collector double: emits three canned runtime events, then idles."""

    def __init__(self, events=()):
        self.events = list(events) if events else list(FAKE_EVENTS)
        self.stopped = False

    def start(self, on_event) -> None:
        for ev in self.events:
            on_event(ev)

    def stop(self) -> None:
        self.stopped = True

"""Dynamic run orchestration (PRD 10).

Pipeline, in order, each step recorded on the run row:
  gate (verify_or_refuse) -> restore clean snapshot -> start VM headless
  -> deliver sample via authenticated guest control (never shared
  folders) -> attach the Frida collector through the contained network
  -> stream normalized events -> stop kills the target and powers off.

Any step that fails records status 'failed' with the step and reason, and
the VM is powered off best-effort. MALHOUND never executes a sample on
the host; the only execution path is inside the verified guest.

UNTESTED on a real Windows VM: this pipeline is implemented against the
VBoxManage/frida interfaces and covered by tests with fakes; it has not
run against a live guest yet (no VirtualBox on the build host).
"""
from __future__ import annotations

import json
import time
from typing import Any

from ..db import Store
from .agent import CollectorError, FridaCollector
from .events import normalize
from .vm import (IsolationReport, VMProfile, VMVerificationError,
                 VirtualBoxProvider, verify_or_refuse)


class DynamicRunner:
    def __init__(self, store: Store,
                 provider: VirtualBoxProvider | None = None,
                 collector_factory=None):
        self.store = store
        self.provider = provider or VirtualBoxProvider()
        # Injectable for tests; defaults to the real Frida collector.
        self.collector_factory = collector_factory or (
            lambda profile, guest_path: FridaCollector(
                profile.frida_address, guest_path))
        self._collectors: dict[int, Any] = {}

    def request_run(self, sample_id: int, profile: VMProfile) -> dict[str, Any]:
        """Attempt to start a dynamic run. The isolation gate is enforced
        here; on refusal the run is recorded as refused with the full
        report, never silently skipped."""
        run_id = self.store.db.execute(
            "INSERT INTO analysis_runs (sample_id, vm_profile, status)"
            " VALUES (?, ?, 'pending')", (sample_id, profile.name)).lastrowid
        self.store.db.commit()

        try:
            report = verify_or_refuse(self.provider, profile)
        except VMVerificationError as exc:
            self.store.db.execute(
                "UPDATE analysis_runs SET status='refused', isolation_report=?"
                " WHERE id=?", (json.dumps({"reason": str(exc)}), run_id))
            self.store.db.commit()
            return {"run_id": run_id, "status": "refused", "reason": str(exc)}

        # Gate passed. Run the real pipeline; any failed step is recorded
        # and the VM is powered off best-effort.
        try:
            self.provider.restore_snapshot(profile)
            self.provider.start(profile)
            row = self.store.db.execute(
                "SELECT sha256 FROM samples WHERE id=?",
                (sample_id,)).fetchone()
            host_sample = self.store.root / "samples" / row["sha256"]
            guest_path = f"C:\\malhound\\{row['sha256']}.exe"
            self.provider.guest_copy(profile, str(host_sample), guest_path)
            collector = self.collector_factory(profile, guest_path)
            collector.start(
                lambda raw: self.store.add_runtime_event(
                    run_id, normalize(raw)))
            self._collectors[run_id] = collector
        except Exception as exc:
            step = f"{type(exc).__name__}: {exc}"
            self.store.db.execute(
                "UPDATE analysis_runs SET status='failed', ended_at=?,"
                " isolation_report=? WHERE id=?",
                (time.time(),
                 json.dumps({"isolation": json.loads(report.to_json()),
                             "failed_step": step}), run_id))
            self.store.db.commit()
            try:
                self.provider.poweroff(profile.name)
            except Exception:
                pass
            return {"run_id": run_id, "status": "failed",
                    "isolation": json.loads(report.to_json()),
                    "failed_step": step,
                    "note": "the run did not start; the failed step is "
                            "recorded on the run"}

        self.store.db.execute(
            "UPDATE analysis_runs SET status='running', started_at=?,"
            " isolation_report=? WHERE id=?",
            (time.time(), report.to_json(), run_id))
        self.store.db.commit()
        return {"run_id": run_id, "status": "running",
                "isolation": json.loads(report.to_json()),
                "note": "running inside the verified guest; collection "
                        "limitations appear as partial/error events in the "
                        "timeline"}

    def stop_run(self, run_id: int) -> None:
        """Real stop: detach the collector, kill the target process, and
        power the VM off - then record the stopped state."""
        collector = self._collectors.pop(run_id, None)
        if collector is not None:
            collector.stop()
        row = self.store.db.execute(
            "SELECT vm_profile FROM analysis_runs WHERE id=?",
            (run_id,)).fetchone()
        if row:
            try:
                self.provider.poweroff(row["vm_profile"])
            except Exception:
                pass  # recorded as stopped either way; power loss also
                      # ends the guest - nothing left running on the host
        self.store.db.execute(
            "UPDATE analysis_runs SET status='stopped', ended_at=? WHERE id=?",
            (time.time(), run_id))
        self.store.db.commit()

    def timeline(self, run_id: int, *, category: str | None = None,
                 process: str | None = None, keyword: str | None = None,
                 since: float | None = None, until: float | None = None
                 ) -> list[dict[str, Any]]:
        q = "SELECT * FROM runtime_events WHERE run_id=?"
        params: list[Any] = [run_id]
        if category:
            q += " AND category=?"; params.append(category)
        if process:
            q += " AND process=?"; params.append(process)
        if since is not None:
            q += " AND ts>=?"; params.append(since)
        if until is not None:
            q += " AND ts<=?"; params.append(until)
        if keyword:
            q += " AND (operation LIKE ? OR args LIKE ?)"
            params += [f"%{keyword}%", f"%{keyword}%"]
        q += " ORDER BY ts"
        rows = self.store.db.execute(q, params).fetchall()
        return [dict(r) for r in rows]

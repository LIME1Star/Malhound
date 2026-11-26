"""Dynamic run orchestration (PRD 10).

Pipeline, in order, each step recorded on the run row:
  gate (verify_or_refuse) -> restore clean snapshot -> start VM headless
  -> deliver sample via authenticated guest control (never shared
  folders) -> attach the Frida collector through the contained network
  -> stream normalized events -> stop detaches the collector, pulls
  guest artifacts (via the guest's artifact manifest) and analyzes any
  memory dumps, then powers off.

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

# Guest-side manifest the collector writes when it has produced
# artifacts (memory dumps etc.): one guest path per line. stop_run pulls
# every listed file before poweroff. Absence of the manifest means the
# guest produced no artifact list - recorded, never treated as an error.
GUEST_MANIFEST = "C:\\malhound\\artifacts.txt"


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
        # Profiles of runs started by this runner, kept in memory so
        # stop_run can fetch guest artifacts (the guest password is
        # never persisted, so a run from a previous session cannot be
        # fetched - recorded honestly in that case).
        self._profiles: dict[int, VMProfile] = {}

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
            self._profiles[run_id] = profile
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
        """Real stop: detach the collector, pull guest artifacts listed
        in the guest's artifact manifest (memory dumps get carved and
        analyzed, results land as findings linked to the run), then
        power the VM off and record the stopped state. Fetch failures
        are recorded as artifact events, never raised: stopping the run
        must not fail because collection did."""
        collector = self._collectors.pop(run_id, None)
        if collector is not None:
            collector.stop()
        row = self.store.db.execute(
            "SELECT sample_id, vm_profile FROM analysis_runs WHERE id=?",
            (run_id,)).fetchone()
        profile = self._profiles.pop(run_id, None)
        if row:
            if profile is None:
                self.store.add_runtime_event(run_id, {
                    "ts": time.time(), "category": "artifact",
                    "operation": "guest_fetch", "args": "{}",
                    "result": "skipped: this run predates the current "
                              "runner session, and guest credentials are "
                              "never persisted; artifacts left in the "
                              "guest",
                    "source": "orchestrator", "status": "partial"})
            else:
                self._fetch_guest_artifacts(
                    run_id, row["sample_id"], profile)
            try:
                self.provider.poweroff(row["vm_profile"])
            except Exception:
                pass  # recorded as stopped either way; power loss also
                      # ends the guest - nothing left running on the host
        self.store.db.execute(
            "UPDATE analysis_runs SET status='stopped', ended_at=? WHERE id=?",
            (time.time(), run_id))
        self.store.db.commit()

    def _fetch_guest_artifacts(self, run_id: int, sample_id: int,
                               profile: VMProfile) -> None:
        """Pull every artifact the guest manifest lists into
        artifacts/run-<id>-guest/ and analyze memory dumps. Each fetch
        and analysis outcome is recorded as an artifact event; failures
        never propagate."""
        from ..memanalysis import analyze_memory_dump_file
        out_dir = self.store.root / "artifacts" / f"run-{run_id}-guest"
        out_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.provider.guest_fetch(profile, GUEST_MANIFEST,
                                      str(out_dir))
        except Exception:
            self.store.add_runtime_event(run_id, {
                "ts": time.time(), "category": "artifact",
                "operation": "guest_fetch",
                "args": json.dumps({"guest_path": GUEST_MANIFEST}),
                "result": "no artifact manifest in the guest; nothing "
                          "to fetch",
                "source": "orchestrator", "status": "collected"})
            return
        manifest = out_dir / "artifacts.txt"
        if not manifest.exists():
            self.store.add_runtime_event(run_id, {
                "ts": time.time(), "category": "artifact",
                "operation": "guest_fetch",
                "args": json.dumps({"guest_path": GUEST_MANIFEST}),
                "result": "manifest fetch reported success but no file "
                          "arrived; nothing analyzed",
                "source": "orchestrator", "status": "error"})
            return
        for guest_path in manifest.read_text().splitlines():
            guest_path = guest_path.strip()
            if not guest_path:
                continue
            host_name = guest_path.replace("/", "\\").split("\\")[-1]
            args = json.dumps({"guest_path": guest_path,
                               "host_path": str(out_dir / host_name)})
            try:
                self.provider.guest_fetch(profile, guest_path,
                                          str(out_dir))
            except Exception as exc:
                self.store.add_runtime_event(run_id, {
                    "ts": time.time(), "category": "artifact",
                    "operation": "guest_fetch", "args": args,
                    "result": f"fetch failed: {exc}",
                    "source": "orchestrator", "status": "error"})
                continue
            host_file = out_dir / host_name
            if not host_file.exists():
                self.store.add_runtime_event(run_id, {
                    "ts": time.time(), "category": "artifact",
                    "operation": "guest_fetch", "args": args,
                    "result": "fetch reported success but the file did "
                              "not arrive",
                    "source": "orchestrator", "status": "error"})
                continue
            self.store.add_runtime_event(run_id, {
                "ts": time.time(), "category": "artifact",
                "operation": "guest_fetch", "args": args,
                "result": f"fetched {host_file.stat().st_size} bytes",
                "source": "orchestrator", "status": "collected"})
            try:
                out = analyze_memory_dump_file(host_file)
            except Exception as exc:
                self.store.add_runtime_event(run_id, {
                    "ts": time.time(), "category": "artifact",
                    "operation": "analyze_memory_dump", "args": args,
                    "result": f"analysis failed: {exc}",
                    "source": "orchestrator", "status": "error"})
                continue
            self.store.add_finding(
                sample_id, "memory", "memory_dump_analysis",
                {k: v for k, v in out.items() if k != "iocs"}
                | {"ioc_counts": {k: len(v)
                                  for k, v in out["iocs"].items()},
                   "source_run": run_id, "guest_path": guest_path})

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

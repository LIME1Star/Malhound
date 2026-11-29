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


def _load_yara_rules() -> tuple[list, int]:
    """Default YARA rules for matching fetched dumps. Returns (rules,
    files_seen); zero rules is a real state (no rule files installed),
    reported as such, never hidden."""
    from ..rules import default_rule_dirs, parse_yara_rules
    from pathlib import Path
    from ..paths import resource_root
    repo = resource_root()
    yara_paths, _capa = default_rule_dirs(repo)
    rules = []
    for p in yara_paths:
        try:
            rules.extend(parse_yara_rules(p.read_text(encoding="utf-8")))
        except Exception:
            continue  # an unparseable rule file narrows coverage;
                      # rules_loaded shows what was usable
    return rules, len(yara_paths)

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
            # DYN-002 / C-9: the gate above verified the VM as found;
            # restore+start can land on a different configuration (a
            # stale snapshot, drifted settings). Re-verify the running
            # guest before the sample is copied in; on failure power
            # off and record the refusal, never run the sample in an
            # unverified state.
            try:
                verify_or_refuse(self.provider, profile)
            except VMVerificationError as exc:
                try:
                    self.provider.poweroff(profile.name)
                except Exception:
                    pass
                self.store.db.execute(
                    "UPDATE analysis_runs SET status='refused',"
                    " isolation_report=? WHERE id=?",
                    (json.dumps({"reason":
                                 "post-start isolation re-check failed: "
                                 + str(exc)}), run_id))
                self.store.db.commit()
                return {"run_id": run_id, "status": "refused",
                        "reason": "post-start isolation re-check failed: "
                                  + str(exc)}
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
        poweroff_error = ""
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
            self._extract_run_iocs(run_id, row["sample_id"])
            try:
                self.provider.poweroff(row["vm_profile"])
            except Exception as exc:
                # Do not claim 'stopped' when the VM may still be running
                # (MH-016): record the failure and a distinct state.
                poweroff_error = f"{type(exc).__name__}: {exc}"
                self.store.add_runtime_event(run_id, {
                    "ts": time.time(), "category": "vm",
                    "operation": "poweroff", "args": "{}",
                    "result": f"poweroff failed: {poweroff_error}",
                    "source": "orchestrator", "status": "error"})
        # C-10: record collection gaps honestly. Any telemetry category
        # with zero events in this run is a limitation of the run, not
        # "nothing happened".
        from .events import CATEGORIES
        seen = {r[0] for r in self.store.db.execute(
            "SELECT DISTINCT category FROM runtime_events WHERE run_id=?",
            (run_id,)).fetchall()}
        gaps = sorted(CATEGORIES - seen - {"agent", "artifact", "vm"})
        limitations = [
            {"category": c,
             "detail": f"no {c} events were collected in this run; "
                       "absence of evidence here is not evidence of "
                       "absence"}
            for c in gaps]
        self.store.db.execute(
            "UPDATE analysis_runs SET status=?, ended_at=?, limitations=?"
            " WHERE id=?",
            ("stop_failed" if poweroff_error else "stopped",
             time.time(), json.dumps(limitations), run_id))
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
        except Exception as exc:
            # A missing manifest and a broken fetch look the same to the
            # caller, so say what the error was instead of asserting one.
            self.store.add_runtime_event(run_id, {
                "ts": time.time(), "category": "artifact",
                "operation": "guest_fetch",
                "args": json.dumps({"guest_path": GUEST_MANIFEST}),
                "result": "manifest not fetched (no manifest in the guest, "
                          f"or the fetch failed): {type(exc).__name__}: "
                          f"{exc}",
                "source": "orchestrator", "status": "error"})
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
        for guest_path in manifest.read_text(encoding="utf-8").splitlines():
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
            try:
                self._match_dump_rules(run_id, sample_id, host_file,
                                       guest_path)
            except Exception as exc:
                self.store.add_runtime_event(run_id, {
                    "ts": time.time(), "category": "artifact",
                    "operation": "dump_rule_match", "args": args,
                    "result": f"rule matching failed: {exc}",
                    "source": "orchestrator", "status": "error"})

    def _match_dump_rules(self, run_id: int, sample_id: int,
                          host_file, guest_path: str) -> None:
        """YARA-match one fetched dump with the default rules and record
        the outcome as a finding. Zero loaded rules is reported, not
        hidden. A match is a signature hit on dump bytes, not proof of
        behavior - the finding says so."""
        from ..rules import yara_match
        rules, files_seen = _load_yara_rules()
        matches = yara_match(host_file.read_bytes(), rules)
        self.store.add_finding(
            sample_id, "dynamic", "dump_yara_matches",
            {"matches": [{"rule": h["rule"], "tags": h["tags"]}
                         for h in matches],
             "rules_loaded": len(rules), "rule_files_seen": files_seen,
             "source_run": run_id, "guest_path": guest_path,
             "note": "signature matches over fetched dump bytes; a hit "
                     "marks resemblance to a rule, not confirmed "
                     "behavior"})

    def _extract_run_iocs(self, run_id: int, sample_id: int) -> None:
        """Extract IOCs from the run's recorded event fields into a
        finding linked to the run. Every category reported, empty ones
        included."""
        from ..iocs import extract_iocs
        from ..memanalysis import _IOC_CATEGORIES
        rows = self.store.db.execute(
            "SELECT args, result FROM runtime_events WHERE run_id=?",
            (run_id,)).fetchall()
        texts = []
        for r in rows:
            if r["args"]:
                texts.append(r["args"])
            if r["result"]:
                texts.append(r["result"])
        raw = extract_iocs(texts)
        self.store.add_finding(
            sample_id, "dynamic", "runtime_iocs",
            {"iocs": {cat: raw.get(cat, []) for cat in _IOC_CATEGORIES},
             "source_run": run_id,
             "note": "extracted from runtime event fields (arguments and "
                     "results); an indicator observed in an event is "
                     "still not proof of intent"})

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

"""Dynamic run orchestration: gate -> (launch, deliver, instrument - NOT
YET WIRED) -> normalize events -> record limitations.

Current state, honestly: the isolation gate (verify_or_refuse) is enforced
and a refusal is recorded with its reason. When the gate passes, the run
is recorded as 'gate_passed' - nothing is launched. The VM is not
started, the sample is not delivered to a guest, and the Frida draft
script below is never executed. No runtime events can exist yet.
MALHOUND never executes a sample on the host.
"""
from __future__ import annotations

import json
import time
from typing import Any

from ..db import Store
from .vm import (IsolationReport, VMProfile, VMVerificationError,
                 VirtualBoxProvider, verify_or_refuse)

# Frida script DRAFT: hooks the API categories the PRD lists. This script
# is not deployed or executed anywhere yet - no guest agent exists to
# receive it. It is kept as the planned collection set.
FRIDA_AGENT_SCRIPT = r"""
'use strict';
const hooks = [
  ["kernel32.dll", "CreateProcessW", "process"],
  ["kernel32.dll", "CreateFileW", "file"],
  ["kernel32.dll", "WriteFile", "file"],
  ["kernel32.dll", "VirtualAlloc", "memory"],
  ["kernel32.dll", "VirtualProtect", "memory"],
  ["kernel32.dll", "CreateRemoteThread", "process"],
  ["advapi32.dll", "RegSetValueExW", "registry"],
  ["advapi32.dll", "RegCreateKeyExW", "registry"],
  ["ws2_32.dll", "connect", "network"],
  ["ws2_32.dll", "send", "network"],
];
let attached = 0, failed = 0;
for (const [mod, fn, category] of hooks) {
  try {
    const addr = Module.findExportByName(mod, fn);
    if (addr === null) { failed++; continue; }
    Interceptor.attach(addr, {
      onEnter(args) {
        send({category, operation: fn, ts: Date.now() / 1000,
              note: "arguments not decoded in this build"});
      }
    });
    attached++;
  } catch (e) { failed++; }
}
send({category: "agent", operation: "hook_summary", attached, failed,
      limitation: "hook coverage is partial; undecodable or absent exports " +
                  "are not observed"});
"""


class DynamicRunner:
    def __init__(self, store: Store, provider: VirtualBoxProvider | None = None):
        self.store = store
        self.provider = provider or VirtualBoxProvider()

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

        # The gate passed. Execution is intentionally not wired yet: no
        # VM launch, no sample delivery, no instrumentation. Record that
        # honestly instead of claiming a run is in progress.
        self.store.db.execute(
            "UPDATE analysis_runs SET status='gate_passed',"
            " isolation_report=? WHERE id=?",
            (report.to_json(), run_id))
        self.store.db.commit()
        return {"run_id": run_id, "status": "gate_passed",
                "isolation": json.loads(report.to_json()),
                "note": "Isolation verified. Execution is not implemented "
                        "yet: the VM was not started, the sample was not "
                        "delivered, and no Frida agent ran. No runtime "
                        "events exist for this run."}

    def stop_run(self, run_id: int) -> None:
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

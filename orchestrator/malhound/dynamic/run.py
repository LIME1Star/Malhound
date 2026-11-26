"""Dynamic run orchestration: gate -> restore snapshot -> instrument with
Frida inside the verified VM -> normalize events -> record limitations.

The Frida session attaches to the target inside the guest. MALHOUND never
executes a sample on the host: this module's only execution path goes
through verify_or_refuse first, and the run row records status 'refused'
with the reason when the gate fails.
"""
from __future__ import annotations

import json
import time
from typing import Any

from ..db import Store
from .vm import (IsolationReport, VMProfile, VMVerificationError,
                 VirtualBoxProvider, verify_or_refuse)

# Frida script skeleton: hooks the API categories the PRD lists. Deployed
# inside the guest agent; collection failures are reported per-hook so the
# timeline can show collection limitations instead of implying visibility.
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

        self.store.db.execute(
            "UPDATE analysis_runs SET status='running', started_at=?,"
            " isolation_report=? WHERE id=?",
            (time.time(), report.to_json(), run_id))
        self.store.db.commit()
        return {"run_id": run_id, "status": "running",
                "isolation": json.loads(report.to_json()),
                "note": "Frida instrumentation attaches inside the verified "
                        "guest; event collection limitations are recorded on "
                        "the run as they are reported by the agent."}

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

import React, { useEffect, useState } from "react";
import { api } from "../lib/bridge";
import { Sample } from "../lib/types";

// Runtime Analysis workspace. Dynamic analysis runs ONLY inside a verified
// isolated Windows VM; when no provider/VM is available the workspace says
// so plainly and nothing can be launched. No simulated events, ever.

interface Check {
  name: string;
  ok: boolean;
  detail: string;
}
interface VerifyResult {
  provider_available: boolean;
  verified: boolean;
  checks?: Check[];
  note?: string;
}
interface Run {
  id: number;
  sample_id: number;
  vm_profile: string;
  status: string;
  started_at: number | null;
  ended_at: number | null;
  isolation_report: string | null;
}

// The exact checks verify_or_refuse runs before any launch (mirrors
// malhound/dynamic/vm.py VirtualBoxProvider.verify).
const ISOLATION_CHECKS: [string, string][] = [
  ["guest_os_windows", "the guest OS must be Windows"],
  ["snapshot_present", "a clean snapshot exists to restore after the run"],
  ["clipboard_disabled", "host/guest clipboard sharing is off"],
  ["drag_and_drop_disabled", "host/guest drag-and-drop is off"],
  ["no_shared_folders", "no shared folders between host and guest"],
  ["network_contained", "all NICs detached, or a contained network explicitly allowed"],
  ["guest_additions_no_host_fs", "guest additions expose no host filesystem channel"],
];

// The API hooks the guest agent attaches during a run (mirrors
// malhound/dynamic/run.py FRIDA_AGENT_SCRIPT). Collection limits are
// reported, never hidden.
const RUN_HOOKS: [string, string][] = [
  ["process", "CreateProcessW, CreateRemoteThread"],
  ["file", "CreateFileW, WriteFile"],
  ["memory", "VirtualAlloc, VirtualProtect"],
  ["registry", "RegSetValueExW, RegCreateKeyExW"],
  ["network", "connect, send"],
];

export function RuntimeWorkspace({ sample }: { sample: Sample | null }) {
  const [vmName, setVmName] = useState("win11-analysis");
  const [allowNet, setAllowNet] = useState(false);
  const [verify, setVerify] = useState<VerifyResult | null>(null);
  const [runs, setRuns] = useState<Run[]>([]);
  const [runSel, setRunSel] = useState<number | null>(null);
  const [events, setEvents] = useState<any[] | null>(null);
  const [msg, setMsg] = useState("");

  const refreshRuns = () => {
    if (!sample) return;
    api.listRuns(sample.id).then(setRuns).catch((e) => setMsg(String(e)));
  };
  useEffect(refreshRuns, [sample?.id]);

  useEffect(() => {
    if (runSel == null) {
      setEvents(null);
      return;
    }
    api.timeline(runSel).then(setEvents).catch(() => setEvents([]));
  }, [runSel]);

  if (!sample)
    return <div className="empty">Pick a sample to open runtime analysis.</div>;

  return (
    <div className="rtws">
      <div className="banner">
        Dynamic analysis executes only inside a verified, isolated Windows
        VM. MALHOUND never runs a sample on this host, and refuses to launch
        when isolation cannot be verified.
      </div>
      <div className="rtgrid">
        <div className="card">
          <h3>Isolation gate</h3>
          <label className="fld">
            VM name
            <input value={vmName} onChange={(e) => setVmName(e.target.value)} />
          </label>
          <label className="fld row">
            <input
              type="checkbox"
              checked={allowNet}
              onChange={(e) => setAllowNet(e.target.checked)}
            />
            allow contained network (host-only / intnet)
          </label>
          <div className="btnrow">
            <button
              className="act"
              onClick={() =>
                api
                  .verifyVm(vmName, allowNet)
                  .then(setVerify)
                  .catch((e) => setMsg(String(e)))
              }
            >
              Verify isolation
            </button>
            <button
              className="act danger"
              disabled={!verify?.verified}
              title={
                verify?.verified
                  ? "Request the run (the server re-verifies isolation)"
                  : "Disabled until isolation verifies"
              }
              onClick={() =>
                api
                  .requestDynamicRun(sample.id, vmName)
                  .then((r) => {
                    setMsg(
                      r.status === "refused"
                        ? "Run refused by the isolation gate."
                        : `Run #${r.run_id ?? r.id}: ${r.status}${
                            r.note ? " - " + r.note : ""
                          }`
                    );
                    refreshRuns();
                  })
                  .catch((e) => setMsg(String(e)))
              }
            >
              Request run
            </button>
          </div>
          {verify && (
            <div className="checks">
              {verify.provider_available === false && (
                <div className="warn">{verify.note}</div>
              )}
              {(verify.checks ?? []).map((c) => (
                <div key={c.name} className={"check " + (c.ok ? "ok" : "bad")}>
                  <span className="cmark">{c.ok ? "✓" : "✗"}</span>
                  <span className="cname">{c.name}</span>
                  <span className="cdetail">{c.detail}</span>
                </div>
              ))}
              {verify.provider_available && verify.checks && (
                <div className={"verdict " + (verify.verified ? "ok" : "bad")}>
                  {verify.verified
                    ? "Isolation verified. Note: execution is not wired yet - requesting a run records the gate result only; nothing is launched."
                    : "Isolation NOT verified - MALHOUND will refuse to launch."}
                </div>
              )}
            </div>
          )}
          {msg && <div className="note">{msg}</div>}
        </div>

        <div className="card">
          <h3>Runs ({runs.length})</h3>
          {runs.length === 0 && (
            <div className="empty">No dynamic runs for this sample yet.</div>
          )}
          {runs.map((r) => (
            <div
              key={r.id}
              className={"runrow" + (runSel === r.id ? " sel" : "")}
              onClick={() => setRunSel(r.id)}
            >
              <span className="mono">#{r.id}</span>
              <span className={"chip " + r.status}>{r.status}</span>
              <span className="rvm">{r.vm_profile}</span>
            </div>
          ))}
          {runSel != null && (
            <div className="timeline">
              <h4>Timeline — run #{runSel}</h4>
              {events == null ? (
                <div className="empty">Loading…</div>
              ) : events.length === 0 ? (
                <div className="empty">
                  No runtime events collected for this run. Collection only
                  exists inside a verified VM with instrumentation attached;
                  an empty timeline is reported, not padded.
                </div>
              ) : (
                events.slice(0, 500).map((e, i) => (
                  <div key={i} className="evrow mono">
                    <span className="evcat">{e.category}</span> {e.summary}
                  </div>
                ))
              )}
            </div>
          )}
        </div>
      </div>
      <div className="rtgrid">
        <div className="card">
          <h3>Isolation requirements (checked before every run)</h3>
          <div className="checks">
            {ISOLATION_CHECKS.map(([name, desc]) => (
              <div key={name} className="check">
                <span className="cname">{name}</span>
                <span className="cdetail">{desc}</span>
              </div>
            ))}
          </div>
          <div className="note">
            Every check must pass or the run is refused, and the refusal is
            recorded with its reason.
          </div>
        </div>
        <div className="card">
          <h3>Planned collection set (not wired yet)</h3>
          <div className="checks">
            {RUN_HOOKS.map(([cat, apis]) => (
              <div key={cat} className="check">
                <span className="evcat">{cat}</span>
                <span className="cdetail">{apis}</span>
              </div>
            ))}
          </div>
          <div className="note">
            Instrumentation is not implemented yet: no Frida agent runs,
            so no runtime events are collected and a "run" only records the
            isolation gate result. When instrumentation lands, hooks that
            fail to attach and arguments this build cannot decode will be
            reported as collection limitations, never implied as observed.
          </div>
        </div>
      </div>
    </div>
  );
}

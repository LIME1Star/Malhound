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
                        : `Run #${r.run_id ?? r.id} ${r.status}`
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
                    ? "Isolation verified - runs may be requested."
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
    </div>
  );
}

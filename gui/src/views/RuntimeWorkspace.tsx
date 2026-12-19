import React, { useEffect, useState } from "react";
import { Timeline } from "./Timeline";
import { api } from "../lib/bridge";
import { Sample } from "../lib/types";
import { RunDiff } from "./RunDiff";

// Runtime Analysis workspace. Dynamic analysis runs ONLY inside the
// analyst's own verified, isolated VirtualBox Windows guest - MALHOUND
// neither ships nor creates a VM, and never runs a sample on this host.
// The pipeline (gate -> restore -> start -> deliver -> Frida collection)
// is implemented but UNTESTED on a real guest; the preflight check below
// is how the analyst proves it on their own machine. No simulated
// events, ever.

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

// A run made by the scripted smoke-test provider records "scripted": true in
// its isolation report. It must never read as a real VM run, so the row says so.
function scriptedRun(run: Run): boolean {
  if (!run.isolation_report) return false;
  try {
    return JSON.parse(run.isolation_report)?.scripted === true;
  } catch {
    return false;
  }
}
interface VmProfile {
  name: string;
  clean_snapshot: string;
  guest_user: string;
  frida_address: string;
  allow_contained_network: boolean;
}
interface PreflightStep {
  step: string;
  ok: boolean;
  detail: string;
}
interface PreflightResult {
  ok: boolean;
  steps: PreflightStep[];
  error?: string;
}

// The exact checks verify_or_refuse runs before any launch (mirrors
// malhound/dynamic/vm.py VirtualBoxProvider.verify).
const ISOLATION_CHECKS: [string, string][] = [
  ["guest_os_windows", "the guest OS must be Windows"],
  ["snapshot_present", "the clean snapshot exists BY NAME (existence alone does not pass)"],
  ["clipboard_disabled", "clipboard sharing passes only on the literal 'disabled' setting"],
  ["drag_and_drop_disabled", "drag-and-drop passes only on the literal 'disabled' setting"],
  ["no_shared_folders", "no shared folders between host and guest"],
  ["network_contained", "all NICs detached, or a contained network explicitly allowed"],
  ["guest_additions_no_host_fs", "guest additions expose no host filesystem channel"],
];

// Guest preparation steps for the analyst's own VM.
const SETUP_STEPS: string[] = [
  "Create a Windows 10/11 VM in VirtualBox on this machine. MALHOUND does not create or manage the VM for you.",
  "Install VirtualBox Guest Additions inside the guest - MALHOUND uses authenticated guest control (guestcontrol) to deliver the sample and run commands; without additions nothing can be delivered.",
  "Create a guest user account for MALHOUND and note its username. The password is asked per preflight/run and is never saved.",
  "VM settings -> General -> Advanced: set Shared Clipboard and Drag'n'Drop to Disabled. Any other value, including an unreadable one, fails the gate.",
  "Remove every shared folder (VM settings -> Shared Folders). A single mapping gives the guest a host-filesystem channel and fails the gate.",
  "Networking: detach all adapters for maximum isolation, or use Host-only and enable 'allow contained network' in the profile. NAT and bridged never pass.",
  "Inside the guest, install frida-server (same major version as the host frida package) and start it. Note the guest IP on the host-only network; the Frida address is <guest-ip>:27042. Leave empty to skip the Frida probe and collection.",
  "Shut the guest down cleanly, then take a snapshot named exactly what you put in 'clean snapshot' below (default: clean). Every run restores this snapshot first.",
  "Save the profile, enter the guest password, and Run preflight. Preflight powers your VM on and off and restores the snapshot; every step reports pass/fail with evidence.",
];

// The API hooks the guest agent attaches during a run (mirrors
// malhound/dynamic/agent.py FRIDA_AGENT_SCRIPT). Hooks that fail to
// attach are reported as limitation events, never hidden.
const RUN_HOOKS: [string, string][] = [
  ["process", "CreateProcessW, CreateRemoteThread"],
  ["file", "CreateFileW, WriteFile"],
  ["memory", "VirtualAlloc, VirtualProtect"],
  ["registry", "RegSetValueExW, RegCreateKeyExW"],
  ["network", "connect, send"],
];

export function RuntimeWorkspace({
  sample,
  focusRunId,
  focusEventId,
}: {
  sample: Sample | null;
  focusRunId?: number | null;
  focusEventId?: number | null;
}) {
  const [profiles, setProfiles] = useState<VmProfile[]>([]);
  const [sel, setSel] = useState("");
  const [form, setForm] = useState<VmProfile>({
    name: "",
    clean_snapshot: "clean",
    guest_user: "",
    frida_address: "",
    allow_contained_network: false,
  });
  const [password, setPassword] = useState("");
  const [verify, setVerify] = useState<VerifyResult | null>(null);
  const [preflight, setPreflight] = useState<PreflightResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [runs, setRuns] = useState<Run[]>([]);
  const [runSel, setRunSel] = useState<number | null>(null);
  const [events, setEvents] = useState<any[] | null>(null);
  const [msg, setMsg] = useState("");

  const refreshProfiles = () =>
    api.listVmProfiles().then(setProfiles).catch((e) => setMsg(String(e)));
  useEffect(() => {
    refreshProfiles();
  }, []);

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

  // A clicked evidence row lands here: select the run it cites.
  useEffect(() => {
    if (focusRunId != null) setRunSel(focusRunId);
  }, [focusRunId]);

  const pick = (name: string) => {
    setSel(name);
    const p = profiles.find((x) => x.name === name);
    if (p) setForm({ ...p });
  };

  const vmName = form.name.trim();

  if (!sample)
    return <div className="empty">Pick a sample to open runtime analysis.</div>;

  return (
    <div className="rtws">
      <div className="banner">
        Dynamic analysis executes only inside YOUR verified, isolated
        VirtualBox Windows guest. MALHOUND never runs a sample on this
        host, refuses to launch when isolation cannot be verified, and the
        collection pipeline is implemented but untested on a real guest
        until your preflight passes.
      </div>
      <div className="rtgrid">
        <div className="card">
          <h3>Your analysis VM</h3>
          <label className="fld">
            Saved profiles
            <select value={sel} onChange={(e) => pick(e.target.value)}>
              <option value="">- new / unsaved -</option>
              {profiles.map((p) => (
                <option key={p.name} value={p.name}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
          <label className="fld">
            VM name (as in VirtualBox)
            <input
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
          </label>
          <label className="fld">
            Clean snapshot name
            <input
              value={form.clean_snapshot}
              onChange={(e) =>
                setForm({ ...form, clean_snapshot: e.target.value })
              }
            />
          </label>
          <label className="fld">
            Guest user (guest control account)
            <input
              value={form.guest_user}
              onChange={(e) =>
                setForm({ ...form, guest_user: e.target.value })
              }
            />
          </label>
          <label className="fld">
            Frida address (guest-ip:27042, optional)
            <input
              value={form.frida_address}
              onChange={(e) =>
                setForm({ ...form, frida_address: e.target.value })
              }
            />
          </label>
          <label className="fld row">
            <input
              type="checkbox"
              checked={form.allow_contained_network}
              onChange={(e) =>
                setForm({
                  ...form,
                  allow_contained_network: e.target.checked,
                })
              }
            />
            allow contained network (host-only / intnet)
          </label>
          <div className="btnrow">
            <button
              className="act"
              disabled={!vmName}
              onClick={() =>
                api
                  .saveVmProfile(form)
                  .then(() => {
                    setMsg(`Profile '${vmName}' saved.`);
                    setSel(vmName);
                    refreshProfiles();
                  })
                  .catch((e) => setMsg(String(e)))
              }
            >
              Save profile
            </button>
            <button
              className="act danger"
              disabled={!sel}
              onClick={() =>
                api
                  .deleteVmProfile(sel)
                  .then(() => {
                    setSel("");
                    setMsg(`Profile '${sel}' deleted.`);
                    refreshProfiles();
                  })
                  .catch((e) => setMsg(String(e)))
              }
            >
              Delete
            </button>
          </div>
          {msg && <div className="note">{msg}</div>}
        </div>

        <div className="card">
          <h3>Prepare your guest (one-time)</h3>
          <div className="steps">
            {SETUP_STEPS.map((s, i) => (
              <div key={i} className="step">
                <span className="stepnum">{i + 1}</span>
                <span className="cdetail">{s}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="rtgrid">
        <div className="card">
          <h3>Preflight - prove it on your machine</h3>
          <div className="note">
            Runs the full lifecycle against your VM: isolation gate,
            restore clean snapshot, headless start, guest-control probe
            (a harmless echo), file-copy probe, optional Frida
            reachability, poweroff, restore. Your VM will power on and
            off. Nothing malicious is executed.
          </div>
          <label className="fld">
            Guest password (asked every time, never saved)
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>
          <div className="btnrow">
            <button
              className="act"
              disabled={!vmName || busy}
              onClick={() => {
                setBusy(true);
                setPreflight(null);
                api
                  .preflightVm(vmName, password)
                  .then(setPreflight)
                  .catch((e) => setMsg(String(e)))
                  .finally(() => setBusy(false));
              }}
            >
              {busy ? "Running preflight..." : "Run preflight"}
            </button>
          </div>
          {preflight && (
            <div className="checks">
              {preflight.error && <div className="warn">{preflight.error}</div>}
              {preflight.steps.map((s) => (
                <div
                  key={s.step}
                  className={"check " + (s.ok ? "ok" : "bad")}
                >
                  <span className="cmark">{s.ok ? "✓" : "✗"}</span>
                  <span className="cname">{s.step}</span>
                  <span className="cdetail">{s.detail}</span>
                </div>
              ))}
              <div className={"verdict " + (preflight.ok ? "ok" : "bad")}>
                {preflight.ok
                  ? "Lifecycle validated on your VM. The dynamic pipeline is proven on this machine."
                  : "Preflight failed - the step marked above must pass before MALHOUND can use this guest."}
              </div>
            </div>
          )}
        </div>

        <div className="card">
          <h3>Isolation gate</h3>
          <div className="btnrow">
            <button
              className="act"
              disabled={!vmName}
              onClick={() =>
                api
                  .verifyVm(vmName, form.allow_contained_network, !!sel)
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
                  .requestRun(sample.id, vmName, password)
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
                    ? "Isolation verified for this guest. Requesting a run starts the real pipeline: restore snapshot, start VM, deliver sample, attach Frida collector."
                    : "Isolation NOT verified - MALHOUND will refuse to launch."}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      <div className="rtgrid">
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
              {scriptedRun(r) && (
                <span
                  className="chip scripted"
                  title="Scripted smoke-test run: the isolation checks came from a test double, not from a hypervisor. No VM was contacted and no sample was executed."
                >
                  scripted
                </span>
              )}
              <span className="rvm">{r.vm_profile}</span>
            </div>
          ))}
          {runSel != null && (
            events == null ? (
              <div className="empty">Loading…</div>
            ) : (
              <Timeline
                run={runSel}
                events={events}
                focusEventId={focusEventId}
              />
            )
          )}
        </div>
        <RunDiff runs={runs} />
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
            Every check fails closed: a missing or unreadable value is a
            failure, and the refusal is recorded with its reason.
          </div>
        </div>
        <div className="card">
          <h3>Collection set (implemented, untested on a real VM)</h3>
          <div className="checks">
            {RUN_HOOKS.map(([cat, apis]) => (
              <div key={cat} className="check">
                <span className="evcat">{cat}</span>
                <span className="cdetail">{apis}</span>
              </div>
            ))}
          </div>
          <div className="note">
            The Frida collector is implemented: during a run it attaches
            these hooks inside your guest and streams normalized events to
            the timeline. Hooks that fail to attach and arguments this
            build cannot decode are reported as collection limitations,
            never implied as observed. End-to-end collection is proven
            only when your preflight passes and a real run produces
            events.
          </div>
        </div>
      </div>
    </div>
  );
}

import React, { useCallback, useEffect, useState } from "react";
import { api } from "./lib/bridge";
import { Finding, Sample } from "./lib/types";
import { SamplePicker } from "./views/SamplePicker";
import { BinaryExplorer } from "./views/BinaryExplorer";
import { ControlFlow } from "./views/ControlFlow";
import { CodeWorkspace } from "./views/CodeWorkspace";
import { RuntimeWorkspace } from "./views/RuntimeWorkspace";
import { ReportWorkspace } from "./views/ReportWorkspace";
import logoLockup from "./assets/logo-lockup.png";
import { StringsView } from "./views/StringsView";
import { CapabilitiesView } from "./views/CapabilitiesView";

// The eight PRD workspaces. Each is a thin view over the orchestrator
// bridge; analysis logic lives entirely in the C core and Python layers.
const WORKSPACES = [
  "Investigation Home",
  "Binary Explorer",
  "Disassembly",
  "Control Flow",
  "Runtime Analysis",
  "Behavioral Analysis",
  "Evidence Explorer",
  "Report Viewer",
] as const;

type Workspace = (typeof WORKSPACES)[number];

export default function App() {
  // Fixture mode (static previews/tests) may seed the initial view.
  const fx = (typeof window !== "undefined"
    ? (window as any).__MALHOUND_FIXTURE__
    : null) ?? {};
  const [ws, setWs] = useState<Workspace>(
    fx.initialWorkspace ?? "Investigation Home"
  );
  const [sample, setSample] = useState<Sample | null>(
    fx.initialSample ?? null
  );
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState<string>("");

  const refresh = useCallback(() => {
    if (!sample) {
      setFindings([]);
      return;
    }
    api.getFindings(sample.id).then(setFindings).catch((e) => setError(String(e)));
  }, [sample?.id]);

  useEffect(refresh, [refresh]);

  const byStage = (stage: string) => findings.filter((f) => f.stage === stage);

  const showPicker = ws !== "Investigation Home" && ws !== "Report Viewer";

  return (
    <div className="shell">
      <aside className="sidebar">
        <img className="logoimg" src={logoLockup} alt="MALHOUND" />
        <div className="tagline">Hunt the behavior. Understand the binary.</div>
        <nav className="nav">
          {WORKSPACES.map((w) => (
            <button
              key={w}
              className={w === ws ? "active" : ""}
              onClick={() => setWs(w)}
            >
              {w}
            </button>
          ))}
        </nav>
      </aside>
      <main className="main">
        {error && <div className="card bad">orchestrator: {error}</div>}
        {showPicker && (
          <SamplePicker sample={sample} onSample={(s) => { setSample(s); }} onRan={refresh} />
        )}
        {ws === "Investigation Home" && <InvestigationHome />}
        {ws === "Binary Explorer" && (
          <BinaryExplorer findings={byStage("structure")} />
        )}
        {ws === "Disassembly" && <CodeWorkspace sample={sample} />}
        {ws === "Control Flow" && (
          <ControlFlow sample={sample} findings={byStage("disasm")} />
        )}
        {ws === "Behavioral Analysis" && (
          <CapabilitiesView findings={byStage("rules")} />
        )}
        {ws === "Evidence Explorer" && (
          <StringsView findings={byStage("strings")} />
        )}
        {ws === "Runtime Analysis" && <RuntimeWorkspace sample={sample} />}
        {ws === "Report Viewer" && <ReportWorkspace sample={sample} />}
      </main>
    </div>
  );
}

function InvestigationHome() {
  const [investigations, setInvestigations] = useState<any[]>([]);
  const [name, setName] = useState("");
  useEffect(() => {
    api.listInvestigations().then(setInvestigations).catch(() => {});
  }, []);
  return (
    <>
      <h1>Investigation Home</h1>
      <div className="card">
        <input
          placeholder="new investigation name"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />{" "}
        <button
          className="act"
          onClick={() =>
            name &&
            api.createInvestigation(name).then(() =>
              api.listInvestigations().then(setInvestigations)
            )
          }
        >
          Create
        </button>
      </div>
      {investigations.length === 0 ? (
        <div className="empty">
          No investigations yet. Create one, then import a PE sample from any
          workspace. Importing never executes the sample.
        </div>
      ) : (
        <table>
          <thead>
            <tr><th>name</th><th>status</th><th>created</th></tr>
          </thead>
          <tbody>
            {investigations.map((i) => (
              <tr key={i.id}>
                <td>{i.name}</td>
                <td>{i.status}</td>
                <td>{new Date(i.created_at * 1000).toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}


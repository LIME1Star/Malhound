import React, { useEffect, useState } from "react";
import { api } from "./lib/bridge";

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
  const [ws, setWs] = useState<Workspace>("Investigation Home");
  const [investigations, setInvestigations] = useState<any[]>([]);
  const [error, setError] = useState<string>("");

  useEffect(() => {
    api
      .listInvestigations()
      .then(setInvestigations)
      .catch((e) => setError(String(e)));
  }, []);

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="logo">MALHOUND</div>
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
        {ws === "Investigation Home" && (
          <InvestigationHome investigations={investigations} />
        )}
        {ws !== "Investigation Home" && <Placeholder name={ws} />}
      </main>
    </div>
  );
}

function InvestigationHome({ investigations }: { investigations: any[] }) {
  const [name, setName] = useState("");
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
          onClick={() => name && api.createInvestigation(name)}
        >
          Create
        </button>
      </div>
      {investigations.length === 0 ? (
        <div className="empty">
          No investigations yet. Create one, then import a PE sample.
          Importing never executes the sample.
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

function Placeholder({ name }: { name: string }) {
  return (
    <>
      <h1>{name}</h1>
      <div className="empty">
        Workspace scaffold. Views bind to the same orchestrator actions the
        CLI exposes; rendering components land in the next milestone.
      </div>
      <p className="note">
        Uncertainty and collection limitations are always shown: indicators
        are never presented as proof, and failed stages are listed, not
        hidden.
      </p>
    </>
  );
}

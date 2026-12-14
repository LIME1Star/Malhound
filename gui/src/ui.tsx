import React, { useState } from "react";
import { api } from "./lib/bridge";
import { Sample } from "./lib/types";
import { Activity } from "./motion";

// Shared building blocks for workspaces.

// Workspace-level analysis actions. These live inside the workspaces that
// need them (not in the global chrome) and run against the selected sample.
const ACTIONS: [string, string, (id: number) => Promise<any>][] = [
  ["static", "Static pipeline", (id) => api.runStatic(id)],
  ["deep", "Deep PE", (id) => api.runDeepPe(id)],
  ["cfg", "Recursive disasm", (id) => api.runRecursiveDisasm(id)],
  ["strdec", "Decode strings", (id) => api.runStringDecoding(id)],
  ["rules", "Rules", (id) => api.runRules(id)],
];

export function AnalysisActions({
  sample,
  only,
  onRan,
  extra,
}: {
  sample: Sample | null;
  only?: string[]; // action keys to show; default all
  onRan?: () => void;
  extra?: React.ReactNode; // workspace-owned controls rendered first
}) {
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const shown = ACTIONS.filter(([k]) => !only || only.includes(k));
  return (
    <div className="ws-toolbar">
      {extra}
      {shown.map(([key, label, fn]) => (
        <button
          key={key}
          className="tb-btn"
          disabled={!sample || !!busy}
          title={`Run ${label} on the selected sample`}
          onClick={async () => {
            if (!sample) return;
            setBusy(label);
            setError("");
            try {
              await api.runAndWait(fn(sample.id));
              onRan?.();
            } catch (e) {
              setError(String(e));
            } finally {
              setBusy("");
            }
          }}
        >
          {label}
        </button>
      ))}
      {busy && <Activity name="analysing" label={`${busy} running`} />}
      {error && (
        <span className="bad" style={{ fontSize: 12 }} title={error}>
          action failed
        </span>
      )}
    </div>
  );
}

// Section heading inside a workspace: real typographic hierarchy instead of
// tiny uppercase labels.
export function Section({
  title,
  note,
  children,
}: {
  title: string;
  note?: string;
  children?: React.ReactNode;
}) {
  return (
    <section className="ws-section">
      <div className="ws-section-head">
        <h3>{title}</h3>
        {note && <span className="ws-section-note">{note}</span>}
      </div>
      {children}
    </section>
  );
}

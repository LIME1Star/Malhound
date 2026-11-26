import React, { useEffect, useState } from "react";
import { api } from "../lib/bridge";
import { Sample } from "../lib/types";
import { Icon } from "../icons";

// Global application header: workspace identity on the left, investigation
// and sample context plus the relevant analysis actions on the right.
// Importing a sample never executes it.

export interface WorkspaceMeta {
  title: string;
  sub: string;
}

const STATIC_ACTIONS: [string, string, (id: number) => Promise<any>][] = [
  ["static", "Static pipeline", (id) => api.runStatic(id)],
  ["deep", "Deep PE", (id) => api.runDeepPe(id)],
  ["cfg", "Recursive disasm", (id) => api.runRecursiveDisasm(id)],
  ["strdec", "Decode strings", (id) => api.runStringDecoding(id)],
  ["rules", "Rules", (id) => api.runRules(id)],
];

// Workspaces where sample-level static actions are relevant context.
const ACTION_WORKSPACES = new Set([
  "Binary Explorer",
  "Disassembly",
  "Control Flow",
  "Behavioral Analysis",
  "Evidence Explorer",
]);

export function AppHeader({
  meta,
  sample,
  onSample,
  invId,
  onInv,
  onRan,
}: {
  meta: WorkspaceMeta;
  sample: Sample | null;
  onSample: (s: Sample | null) => void;
  invId: number | null;
  onInv: (id: number | null) => void;
  onRan?: () => void;
}) {
  const [investigations, setInvestigations] = useState<any[]>([]);
  const [samples, setSamples] = useState<Sample[]>([]);
  const [path, setPath] = useState("");
  const [importing, setImporting] = useState(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .listInvestigations()
      .then((l) => {
        setInvestigations(l);
        if (l.length && invId === null) onInv(l[0].id);
      })
      .catch((e) => setError(String(e)));
  }, []);

  useEffect(() => {
    if (invId === null) {
      setSamples([]);
      return;
    }
    api
      .listSamples(invId)
      .then((l) => {
        setSamples(l);
        if (l.length && !sample) onSample(l[0]);
      })
      .catch((e) => setError(String(e)));
  }, [invId]);

  const run = async (label: string, fn: () => Promise<any>) => {
    setBusy(label);
    setError("");
    try {
      await fn();
      if (invId !== null) setSamples(await api.listSamples(invId));
      onRan?.();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy("");
    }
  };

  const showActions = ACTION_WORKSPACES.has(meta.title) && sample;

  return (
    <header className="appheader">
      <div className="hd-title">
        <h1>{meta.title}</h1>
        <div className="hd-sub">{meta.sub}</div>
      </div>
      <div className="hd-context">
        {error && <span className="bad note" title={error}>action failed</span>}
        <select
          title="Investigation"
          value={invId ?? ""}
          onChange={(e) =>
            onInv(e.target.value ? Number(e.target.value) : null)
          }
        >
          {investigations.length === 0 && <option value="">no investigation</option>}
          {investigations.map((i) => (
            <option key={i.id} value={i.id}>
              {i.name}
            </option>
          ))}
        </select>
        <select
          title="Sample"
          value={sample?.id ?? ""}
          onChange={(e) =>
            onSample(
              samples.find((s) => s.id === Number(e.target.value)) ?? null
            )
          }
        >
          <option value="">no sample</option>
          {samples.map((s) => (
            <option key={s.id} value={s.id}>
              {s.file_name}
            </option>
          ))}
        </select>
        {sample && (
          <span
            className="sample-chip"
            title={`${sample.file_name} - sha256 ${sample.sha256}`}
          >
            <span
              className={`chip ${
                sample.analysis_status === "static_complete" ? "ok" : "warn"
              }`}
            >
              {sample.analysis_status}
            </span>
          </span>
        )}
      </div>
      <div className="hd-actions">
        {showActions &&
          STATIC_ACTIONS.map(([key, label, fn]) => (
            <button
              key={key}
              className="act"
              disabled={!!busy}
              title={`Run ${label} on the selected sample`}
              onClick={() => run(label, () => fn(sample!.id))}
            >
              {busy === label ? <span className="spin" /> : null}
              {label}
            </button>
          ))}
        <input
          placeholder="import /path/to/sample.exe"
          value={path}
          onChange={(e) => setPath(e.target.value)}
          style={{ width: 190 }}
          title="Import a PE file into the investigation. Importing never executes the sample."
        />
        <button
          className="act primary"
          disabled={!path || invId === null || importing}
          onClick={() =>
            (async () => {
              setImporting(true);
              setError("");
              try {
                const r = await api.importSample(invId!, path);
                setPath("");
                const l = await api.listSamples(invId!);
                setSamples(l);
                onSample(
                  l.find((s: Sample) => s.id === r.sample_id) ?? null
                );
                onRan?.();
              } catch (e) {
                setError(String(e));
              } finally {
                setImporting(false);
              }
            })()
          }
          title="Import the sample (static analysis only; never executes it)"
        >
          {importing ? <span className="spin" /> : <Icon name="binary" size={14} />}
          Import
        </button>
      </div>
    </header>
  );
}

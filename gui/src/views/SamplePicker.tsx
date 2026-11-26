import React, { useEffect, useState } from "react";
import { api } from "../lib/bridge";
import { Sample } from "../lib/types";

// Investigation + sample selection, sample import, and the static
// pipeline triggers. Importing never executes the sample.
export function SamplePicker({
  sample,
  onSample,
  onRan,
}: {
  sample: Sample | null;
  onSample: (s: Sample | null) => void;
  onRan?: () => void;
}) {
  const [investigations, setInvestigations] = useState<any[]>([]);
  const [samples, setSamples] = useState<Sample[]>([]);
  const [invId, setInvId] = useState<number | null>(null);
  const [path, setPath] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api.listInvestigations().then((l) => {
      setInvestigations(l);
      if (l.length && invId === null) setInvId(l[0].id);
    }).catch((e) => setError(String(e)));
  }, []);

  useEffect(() => {
    if (invId === null) return;
    api.listSamples(invId).then((l) => {
      setSamples(l);
      if (l.length && !sample) onSample(l[0]);
    }).catch((e) => setError(String(e)));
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

  return (
    <div className="card">
      <div className="row">
        <select
          value={invId ?? ""}
          onChange={(e) => setInvId(Number(e.target.value))}
        >
          {investigations.map((i) => (
            <option key={i.id} value={i.id}>{i.name}</option>
          ))}
        </select>
        <select
          value={sample?.id ?? ""}
          onChange={(e) =>
            onSample(samples.find((s) => s.id === Number(e.target.value)) ?? null)
          }
        >
          <option value="">— sample —</option>
          {samples.map((s) => (
            <option key={s.id} value={s.id}>
              {s.filename} ({s.analysis_status})
            </option>
          ))}
        </select>
        <input
          placeholder="/path/to/sample.exe"
          value={path}
          onChange={(e) => setPath(e.target.value)}
          style={{ width: "22rem" }}
        />
        <button
          className="act"
          disabled={!path || invId === null || !!busy}
          onClick={() =>
            run("import", async () => {
              const r = await api.importSample(invId!, path);
              setPath("");
              const l = await api.listSamples(invId!);
              setSamples(l);
              onSample(l.find((s: Sample) => s.id === r.sample_id) ?? null);
            })
          }
        >
          Import (never runs the sample)
        </button>
      </div>
      {sample && (
        <div className="row" style={{ marginTop: ".6rem" }}>
          <span className="note">sha256 {sample.sha256.slice(0, 16)}…</span>
          <button className="act" disabled={!!busy}
            onClick={() => run("static", () => api.runStatic(sample.id))}>
            static pipeline
          </button>
          <button className="act" disabled={!!busy}
            onClick={() => run("deep", () => api.runDeepPe(sample.id))}>
            deep PE
          </button>
          <button className="act" disabled={!!busy}
            onClick={() => run("cfg", () => api.runRecursiveDisasm(sample.id))}>
            recursive disasm
          </button>
          <button className="act" disabled={!!busy}
            onClick={() => run("strdec", () => api.runStringDecoding(sample.id))}>
            decode strings
          </button>
          <button className="act" disabled={!!busy}
            onClick={() => run("rules", () => api.runRules(sample.id))}>
            rules
          </button>
          {busy && <span className="warn">running {busy}…</span>}
        </div>
      )}
      {error && <div className="bad" style={{ marginTop: ".4rem" }}>{error}</div>}
    </div>
  );
}

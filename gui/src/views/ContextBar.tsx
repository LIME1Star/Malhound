import React, { useEffect, useState } from "react";
import { api } from "../lib/bridge";
import { Sample } from "../lib/types";

// Context bar: one calm line of global context - where the analyst is,
// which investigation, which sample, and the sample's analysis state.
// Actions live in the workspaces that own them, not here.

export function ContextBar({
  title,
  sample,
  onSample,
  invId,
  onInv,
}: {
  title: string;
  sample: Sample | null;
  onSample: (s: Sample | null) => void;
  invId: number | null;
  onInv: (id: number | null) => void;
}) {
  const [investigations, setInvestigations] = useState<any[]>([]);
  const [samples, setSamples] = useState<Sample[]>([]);

  useEffect(() => {
    api
      .listInvestigations()
      .then((l) => {
        setInvestigations(l);
        if (l.length && invId === null) onInv(l[0].id);
      })
      .catch(() => {});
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
      .catch(() => {});
  }, [invId]);

  return (
    <div className="contextbar">
      <div className="cb-workspace">{title}</div>
      <div className="cb-sep" />
      <select
        className="cb-select"
        title="Investigation"
        value={invId ?? ""}
        onChange={(e) => onInv(e.target.value ? Number(e.target.value) : null)}
      >
        {investigations.length === 0 && (
          <option value="">no investigation</option>
        )}
        {investigations.map((i) => (
          <option key={i.id} value={i.id}>
            {i.name}
          </option>
        ))}
      </select>
      <select
        className="cb-select wide"
        title="Sample"
        value={sample?.id ?? ""}
        onChange={(e) =>
          onSample(samples.find((s) => s.id === Number(e.target.value)) ?? null)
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
          className={`cb-status ${
            sample.analysis_status === "static_complete" ? "done" : "pending"
          }`}
          title={`${sample.file_name} - sha256 ${sample.sha256}`}
        >
          {sample.analysis_status}
        </span>
      )}
    </div>
  );
}

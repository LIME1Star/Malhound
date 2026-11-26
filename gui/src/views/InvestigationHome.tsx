import React, { useCallback, useEffect, useState } from "react";
import { api } from "../lib/bridge";
import { Sample } from "../lib/types";

// Investigation Home: a real overview of the current investigation -
// samples and their state, what analysis has produced, what is missing,
// recent orchestrator activity, and analyst annotations. Everything comes
// from the investigation_overview action; gaps are shown, never hidden.

interface OverviewSample {
  identity: {
    id: number;
    sha256: string;
    md5: string;
    sha1: string;
    size: number;
    file_name: string;
    detected_type: string;
    imported_at: number;
    analysis_status: string;
  };
  finding_counts: Record<string, number>;
  hypothesis_count: number;
  annotations: any[];
  run_count: number;
  gaps: string[];
}

interface Overview {
  investigation: any;
  samples: OverviewSample[];
  jobs: any[];
}

function fmtSize(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

export function InvestigationHome({
  invId,
  onSample,
  onOpen,
}: {
  invId: number | null;
  onSample: (s: Sample | null) => void;
  onOpen: (ws: string) => void;
}) {
  const [investigations, setInvestigations] = useState<any[]>([]);
  const [ov, setOv] = useState<Overview | null>(null);
  const [name, setName] = useState("");
  const [error, setError] = useState("");

  const loadInvestigations = useCallback(
    () => api.listInvestigations().then(setInvestigations).catch(() => {}),
    []
  );
  useEffect(() => {
    loadInvestigations();
  }, [loadInvestigations]);

  useEffect(() => {
    if (invId === null) {
      setOv(null);
      return;
    }
    api
      .investigationOverview(invId)
      .then(setOv)
      .catch((e) => setError(String(e)));
  }, [invId]);

  if (investigations.length === 0)
    return (
      <>
        <div className="card">
          <h3>New investigation</h3>
          <div className="row">
            <input
              placeholder="investigation name"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
            <button
              className="act primary"
              onClick={() =>
                name && api.createInvestigation(name).then(loadInvestigations)
              }
            >
              Create
            </button>
          </div>
        </div>
        <div className="empty">
          No investigations yet.
          <span className="empty-hint">
            Create one, then import a PE sample from the header. Importing
            never executes the sample.
          </span>
        </div>
      </>
    );

  if (!ov) return <div className="empty">Loading overview…</div>;
  if (ov.investigation?.error || (ov as any).error)
    return <div className="empty">Investigation not found.</div>;

  const inv = ov.investigation;
  const totalFindings = ov.samples.reduce(
    (n, s) => n + Object.values(s.finding_counts).reduce((a, b) => a + b, 0),
    0
  );
  const gapCount = ov.samples.reduce((n, s) => n + s.gaps.length, 0);

  const openSample = (s: OverviewSample, ws: string) => {
    onSample({
      id: s.identity.id,
      investigation_id: invId!,
      sha256: s.identity.sha256,
      file_name: s.identity.file_name,
      size: s.identity.size,
      analysis_status: s.identity.analysis_status,
    });
    onOpen(ws);
  };

  return (
    <>
      {error && <div className="banner warn">{error}</div>}

      <div className="ovstats">
        <div className="ovstat">
          <div className="ovstat-num">{ov.samples.length}</div>
          <div className="ovstat-lbl">samples</div>
        </div>
        <div className="ovstat">
          <div className="ovstat-num">{totalFindings}</div>
          <div className="ovstat-lbl">findings</div>
        </div>
        <div className="ovstat">
          <div className="ovstat-num">
            {ov.samples.reduce((n, s) => n + s.hypothesis_count, 0)}
          </div>
          <div className="ovstat-lbl">hypotheses</div>
        </div>
        <div className="ovstat">
          <div className="ovstat-num">{ov.samples.reduce((n, s) => n + s.run_count, 0)}</div>
          <div className="ovstat-lbl">runtime runs</div>
        </div>
        <div className={`ovstat ${gapCount ? "attn" : ""}`}>
          <div className="ovstat-num">{gapCount}</div>
          <div className="ovstat-lbl">open gaps</div>
        </div>
      </div>

      <div className="card">
        <h3>
          {inv.name}{" "}
          <span className={`chip ${inv.status === "open" ? "info" : ""}`}>
            {inv.status}
          </span>
        </h3>
        <div className="note">
          Created {new Date(inv.created_at * 1000).toLocaleString()}
          {" · "}
          {investigations.length} investigation
          {investigations.length === 1 ? "" : "s"} in this workspace
        </div>
      </div>

      <div className="seclabel">Samples</div>
      {ov.samples.length === 0 ? (
        <div className="empty">
          No samples imported.
          <span className="empty-hint">
            Use the import field in the header. Importing never executes the
            sample.
          </span>
        </div>
      ) : (
        <div className="card" style={{ padding: 0 }}>
          <table>
            <thead>
              <tr>
                <th>sample</th>
                <th>type</th>
                <th>size</th>
                <th>sha-256</th>
                <th>status</th>
                <th>findings</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {ov.samples.map((s) => (
                <tr key={s.identity.id}>
                  <td>{s.identity.file_name}</td>
                  <td className="mono">{s.identity.detected_type}</td>
                  <td>{fmtSize(s.identity.size)}</td>
                  <td className="mono" title={s.identity.sha256}>
                    {s.identity.sha256.slice(0, 16)}…
                  </td>
                  <td>
                    <span
                      className={`chip ${
                        s.identity.analysis_status === "static_complete"
                          ? "ok"
                          : "warn"
                      }`}
                    >
                      {s.identity.analysis_status}
                    </span>
                  </td>
                  <td>
                    {Object.values(s.finding_counts).reduce((a, b) => a + b, 0)}
                  </td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    <button
                      className="act"
                      onClick={() => openSample(s, "Binary Explorer")}
                    >
                      Explore
                    </button>{" "}
                    <button
                      className="act"
                      onClick={() => openSample(s, "Disassembly")}
                    >
                      Disassemble
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {ov.samples.some((s) => s.gaps.length > 0) && (
        <>
          <div className="seclabel">Needs attention</div>
          <div className="card">
            {ov.samples
              .filter((s) => s.gaps.length > 0)
              .map((s) => (
                <div key={s.identity.id} style={{ marginBottom: 10 }}>
                  <div className="note" style={{ marginBottom: 4 }}>
                    <b style={{ color: "var(--text)" }}>
                      {s.identity.file_name}
                    </b>
                  </div>
                  {s.gaps.map((g, i) => (
                    <div key={i} className="warn" style={{ fontSize: 12.5, padding: "1px 0" }}>
                      · {g}
                    </div>
                  ))}
                </div>
              ))}
            <div className="note">
              Gaps are stages that produced no results. They are shown so an
              unfinished analysis is never mistaken for a clean one.
            </div>
          </div>
        </>
      )}

      <div className="seclabel">Recent analysis activity</div>
      <div className="card" style={{ padding: 0 }}>
        {ov.jobs.length === 0 ? (
          <div className="empty" style={{ border: 0, margin: 0 }}>
            No analysis jobs recorded yet.
          </div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>job</th>
                <th>target</th>
                <th>status</th>
                <th>updated</th>
              </tr>
            </thead>
            <tbody>
              {ov.jobs.slice(0, 12).map((j) => (
                <tr key={j.id}>
                  <td>{j.kind}</td>
                  <td className="mono">
                    {j.target_type} #{j.target_id}
                  </td>
                  <td>
                    <span
                      className={`chip ${
                        j.status === "done"
                          ? "ok"
                          : j.status === "failed"
                          ? "bad"
                          : "warn"
                      }`}
                    >
                      {j.status}
                    </span>
                  </td>
                  <td className="note">
                    {j.updated_at
                      ? new Date(j.updated_at * 1000).toLocaleString()
                      : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {ov.samples.some((s) => s.annotations.length > 0) && (
        <>
          <div className="seclabel">Analyst annotations</div>
          <div className="card">
            {ov.samples.flatMap((s) =>
              s.annotations.map((a: any) => (
                <div key={a.id} className="caprow">
                  <div className="note">
                    {s.identity.file_name} ·{" "}
                    {new Date(a.created_at * 1000).toLocaleString()}
                  </div>
                  <div>{a.body}</div>
                </div>
              ))
            )}
          </div>
        </>
      )}
    </>
  );
}

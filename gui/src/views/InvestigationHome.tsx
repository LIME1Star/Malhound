import logoMarkT from "../assets/logo-mark-t.png";
import React, { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "../lib/bridge";
import { SampleCompare } from "./SampleCompare";
import { Sample } from "../lib/types";
import { AnalysisActions } from "../ui";
import { Icon } from "../icons";
import { open as openFileDialog } from "@tauri-apps/plugin-dialog";

// Investigation Home: orientation, not a dashboard. A per-sample pipeline
// status board (which stages actually produced results, which failed,
// which never ran), the evidence gaps the orchestrator itself reports,
// and the hypothesis review queue. Every number and chip is derived from
// the investigation_overview action and the jobs table - nothing padded.

// Stage order mirrors report._STAGE_ORDER in the orchestrator.
const STAGES = [
  "structure",
  "imports",
  "exports",
  "strings",
  "entropy",
  "disasm",
  "dynamic",
  "correlation",
];

interface OverviewSample {
  identity: {
    id: number;
    sha256: string;
    file_name: string;
    size: number;
    detected_type: string;
    analysis_status: string;
  };
  finding_counts: Record<string, number>;
  hypothesis_count: number;
  annotations: any[];
  run_count: number;
  gaps: string[];
}

interface Job {
  id: number;
  kind: string;
  target_type: string;
  target_id: number;
  status: string;
  detail: string;
  progress: number;
  created_at: number;
}

interface Overview {
  investigation: any;
  samples: OverviewSample[];
  jobs: Job[];
}

function fmtSize(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

function timeAgo(ts: number): string {
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return `${Math.floor(s)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function InvestigationHome({
  invId,
  sample,
  onSample,
  onOpen,
}: {
  invId: number | null;
  sample: Sample | null;
  onSample: (s: Sample | null) => void;
  onOpen: (ws: string) => void;
}) {
  const [ov, setOv] = useState<Overview | null>(null);
  const [hypo, setHypo] = useState<any[]>([]);
  const [importPath, setImportPath] = useState("");
  const [importing, setImporting] = useState(false);

  const load = useCallback(() => {
    if (!invId) return;
    api.investigationOverview(invId).then(setOv).catch(() => {});
  }, [invId]);
  useEffect(load, [load]);

  // While any job is pending/running, refresh so progress and terminal
  // states show up without a manual reload.
  const activeJobs = (ov?.jobs ?? []).some(
    (j) => j.status === "running" || j.status === "pending"
  );
  useEffect(() => {
    if (!activeJobs) return;
    const t = setInterval(load, 1500);
    return () => clearInterval(t);
  }, [activeJobs, load]);

  // Hypothesis review queue for the selected sample (proposed only).
  useEffect(() => {
    if (!sample) {
      setHypo([]);
      return;
    }
    api
      .hypotheses(sample.id)
      .then((hs: any[]) =>
        setHypo(hs.filter((h) => h.status === "proposed"))
      )
      .catch(() => setHypo([]));
  }, [sample?.id]);

  const failedBySample = useMemo(() => {
    const m = new Map<number, Job[]>();
    for (const j of ov?.jobs ?? []) {
      if (j.status !== "failed" || j.target_type !== "sample") continue;
      const arr = m.get(j.target_id) ?? [];
      arr.push(j);
      m.set(j.target_id, arr);
    }
    return m;
  }, [ov]);

  const pick = (os: OverviewSample) =>
    onSample({
      id: os.identity.id,
      investigation_id: invId ?? 0,
      sha256: os.identity.sha256,
      file_name: os.identity.file_name,
      size: os.identity.size,
      analysis_status: os.identity.analysis_status,
    });

  const attention = (ov?.samples ?? []).filter(
    (s) => s.gaps.length > 0 || (failedBySample.get(s.identity.id) ?? []).length > 0
  );

  return (
    <>
      <AnalysisActions
        sample={sample}
        onRan={load}
        extra={
          <>
            <input
              className="import-path"
              placeholder="path to sample on this machine…"
              value={importPath}
              onChange={(e) => setImportPath(e.target.value)}
            />
            <button
              className="tb-btn"
              title="Pick the sample with the file dialog. Only paths chosen here (or under a chosen folder) can be imported (MH1-GUI-003)."
              onClick={() => {
                openFileDialog({ multiple: false, directory: false })
                  .then((picked) => {
                    if (typeof picked === "string") {
                      api.registerUserPath(picked).finally(() =>
                        setImportPath(picked)
                      );
                    }
                  })
                  .catch(() => {});
              }}
            >
              Pick…
            </button>
            <button
              className="tb-btn"
              disabled={!invId || !importPath.trim() || importing}
              title="Import the file as a sample. Importing copies bytes; it never executes them."
              onClick={() => {
                if (!invId || !importPath.trim()) return;
                setImporting(true);
                api
                  .registerUserPath(importPath.trim())
                  .catch(() => {})
                  .then(() => api.importSample(invId, importPath.trim()))
                  .then(() => {
                    setImportPath("");
                    load();
                  })
                  .catch(() => {})
                  .finally(() => setImporting(false));
              }}
            >
              {importing ? "Importing…" : "Import sample"}
            </button>
            <span className="tb-sep" />
          </>
        }
      />
      <div className="ws-body">
        <div className="brand-band">
          <img src={logoMarkT} alt="" className="bb-mark" />
          <div className="bb-text">
            <div className="bb-word">MALHOUND</div>
            <div className="bb-sub">
              Malware reverse engineering &amp; behavioral analysis
            </div>
          </div>
          <div className="bb-tag" aria-hidden="true">
            <span>Investigate.</span>
            <span>Analyze.</span>
            <span className="amber">Understand.</span>
          </div>
        </div>
        <div className="home-grid">
          <div className="home-main">
            <div className="col-h">
              <Icon name="binary-explorer" size={13} /> sample status board
              {ov?.investigation && (
                <span className="muted" style={{ fontWeight: 400 }}>
                  {ov.investigation.name}
                </span>
              )}
              {ov?.investigation && invId && (
                <span style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
                  <button
                    className="act"
                    onClick={() => {
                      const name = window.prompt(
                        "Rename investigation",
                        ov.investigation.name
                      );
                      if (name && name !== ov.investigation.name) {
                        api.renameInvestigation(invId, name).then(load);
                      }
                    }}
                  >
                    rename
                  </button>
                  <button
                    className="act danger"
                    onClick={() => {
                      const ok = window.confirm(
                        `Delete investigation "${ov.investigation.name}"? ` +
                        "Its findings, runs and annotations are removed. " +
                        "Sample bytes shared with another investigation are kept."
                      );
                      if (ok) {
                        api.deleteInvestigation(invId).then(() => {
                          onSample(null);
                        });
                      }
                    }}
                  >
                    delete
                  </button>
                </span>
              )}
            </div>
            {(ov?.samples ?? []).map((s) => {
              const idn = s.identity;
              const failed = failedBySample.get(idn.id) ?? [];
              const totalFindings = Object.values(s.finding_counts).reduce(
                (a, b) => a + b,
                0
              );
              return (
                <div
                  key={idn.id}
                  className={
                    "board-row" + (sample?.id === idn.id ? " on" : "")
                  }
                  onClick={() => pick(s)}
                >
                  <div className="board-head">
                    <span className="board-name mono">{idn.file_name}</span>
                    <span className="muted">{idn.detected_type}</span>
                    <span className="muted">{fmtSize(idn.size)}</span>
                    <span className={"status-chip st-" + idn.analysis_status}>
                      {idn.analysis_status}
                    </span>
                    <span className="sp" />
                    <span className="muted">{totalFindings} findings</span>
                    <span className="muted">
                      {s.hypothesis_count} hypotheses
                    </span>
                    <span className="muted">{s.run_count} runs</span>
                  </div>
                  <div className="stage-chips">
                    {STAGES.map((st) => {
                      const done =
                        st === "dynamic"
                          ? s.run_count > 0
                          : (s.finding_counts[st] ?? 0) > 0;
                      const isFail = failed.some(
                        (j) =>
                          j.kind.includes(st) ||
                          (st === "disasm" && j.kind.includes("disasm")) ||
                          (st === "correlation" && j.kind.includes("correlat"))
                      );
                      return (
                        <span
                          key={st}
                          className={
                            "stage " +
                            (isFail ? "st-fail" : done ? "st-done" : "st-none")
                          }
                          title={
                            isFail
                              ? "a job for this stage failed"
                              : done
                              ? "results recorded"
                              : "no results"
                          }
                        >
                          {st}
                        </span>
                      );
                    })}
                    <span
                      className={
                        "stage " +
                        (s.annotations.length > 0 ? "st-done" : "st-none")
                      }
                      title={`${s.annotations.length} annotations`}
                    >
                      annotate
                    </span>
                  </div>
                  {failed.length > 0 && (
                    <div className="board-fail">
                      failed:{" "}
                      {failed
                        .map((j) => j.kind)
                        .filter((v, i, a) => a.indexOf(v) === i)
                        .join(", ")}
                    </div>
                  )}
                  {sample?.id === idn.id && s.gaps.length > 0 && (
                    <div className="board-gaps">
                      {s.gaps.map((g, i) => (
                        <div key={i} className="gap-row">
                          {g}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
            {(ov?.samples ?? []).length === 0 && (
              <div className="empty-note">
                No samples in this investigation yet. Import one to begin.
              </div>
            )}

            <div className="col-h" style={{ marginTop: 20 }}>
              <Icon name="search" size={13} /> needs attention
            </div>
            {attention.length === 0 && (
              <div className="empty-note">
                No open gaps or failed jobs across samples.
              </div>
            )}
            {attention.map((s) => (
              <div
                key={s.identity.id}
                className="ledger-row clickable"
                onClick={() => pick(s)}
              >
                <span className="mono">{s.identity.file_name}</span>
                <span className="warn">{s.gaps.length} gaps</span>
                {(failedBySample.get(s.identity.id) ?? []).length > 0 && (
                  <span className="bad">
                    {(failedBySample.get(s.identity.id) ?? []).length} failed
                    jobs
                  </span>
                )}
              </div>
            ))}
          </div>

          <div className="home-side">
            <div className="col-h">
              <Icon name="behavioural-analysis" size={13} /> hypothesis review
            </div>
            {!sample && (
              <div className="empty-note">
                Select a sample to review its proposed hypotheses.
              </div>
            )}
            {sample && hypo.length === 0 && (
              <div className="empty-note">
                No hypotheses awaiting review for {sample.file_name}.
              </div>
            )}
            {hypo.map((h) => (
              <div
                key={h.id}
                className="hypo-row clickable"
                onClick={() => onOpen("Behavioral Analysis")}
              >
                <span className={"sev sev-" + h.severity}>{h.severity}</span>
                <span className="hypo-title">{h.title}</span>
              </div>
            ))}

            <div className="col-h" style={{ marginTop: 20 }}>
              <Icon name="refresh" size={13} /> recent jobs
            </div>
            {(ov?.jobs ?? []).slice(0, 10).map((j) => (
              <div key={j.id} className="ledger-row">
                <span className="mono" style={{ flex: 1 }}>
                  {j.kind}
                  {j.status === "running" &&
                    typeof j.progress === "number" &&
                    ` ${Math.round(j.progress * 100)}%`}
                </span>
                {(j.status === "running" || j.status === "pending") && (
                  <button
                    className="jobcancel"
                    title="Cancel this job"
                    onClick={() =>
                      api
                        .cancelJob(j.id)
                        .then(load)
                        .catch(() => {})
                    }
                  >
                    cancel
                  </button>
                )}
                <span
                  className={
                    j.status === "failed"
                      ? "bad"
                      : j.status === "completed"
                      ? "ok"
                      : "muted"
                  }
                >
                  {j.status}
                </span>
                <span className="muted">{timeAgo(j.created_at)}</span>
              </div>
            ))}
            {(ov?.jobs ?? []).length === 0 && (
              <div className="empty-note">No jobs recorded yet.</div>
            )}
          </div>
        </div>
      </div>
      <SampleCompare invId={invId} />
    </>
  );
}

export default InvestigationHome;

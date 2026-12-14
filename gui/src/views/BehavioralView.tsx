import React, { useCallback, useEffect, useState } from "react";
import { api } from "../lib/bridge";
import { Finding, Sample } from "../lib/types";
import { Icon } from "../icons";
import { AnalysisActions } from "../ui";
import { EvidenceBadge } from "../badges";
import { hypothesisBadge } from "../lib/evidence";

// Behavioral Analysis: what the evidence suggests, not a dump of findings.
// Hypotheses (tool-proposed until an analyst confirms or rejects) are
// expandable into their supporting and contradicting evidence. Rule-based
// capability matches are static indicators, labeled as such.

interface Hypothesis {
  id: number;
  kind: string;
  explanation: string;
  state: string;
  source: string;
  confidence: string;
  confidence_basis: string;
  created_at: number;
  evidence: any[];
}

// Render a rule-condition tree ({and:[...]}, {or:[...]}, {not:...},
// {characteristic:...}, {match:...}) as readable text instead of crashing
// on the raw object.
function condToStr(c: any): string {
  if (c == null) return "";
  if (typeof c === "string") return c;
  if (typeof c === "number" || typeof c === "boolean") return String(c);
  if (Array.isArray(c)) return c.map(condToStr).filter(Boolean).join("; ");
  if (typeof c === "object") {
    if (Array.isArray(c.and))
      return c.and.map(condToStr).filter(Boolean).join(" AND ");
    if (Array.isArray(c.or))
      return c.or.map(condToStr).filter(Boolean).join(" OR ");
    if (c.not) return "NOT " + condToStr(c.not);
    const parts = Object.entries(c).map(
      ([k, v]) => `${k}: ${condToStr(v)}`
    );
    return parts.join(", ");
  }
  return String(c);
}

function StateChip({ state }: { state: string }) {
  // The pack's badge: colour, border pattern and glyph together, plus the
  // state's own label. needs_investigation has no badge of its own and is
  // mapped onto the unknown channel rather than being shown as proposed.
  const b = hypothesisBadge(state);
  return (
    <EvidenceBadge
      state={b.badge}
      label={b.label}
      size={20}
      title={
        b.mapped
          ? `${b.label} (no badge for this state in the pack; shown as ${b.badge})`
          : b.label
      }
    />
  );
}

// One-line summary of an evidence row's recorded detail. The detail is
// a JSON snapshot of the referenced fact; never trust a missing field.
function evDetail(e: any): string {
  const d = e.ref_detail || {};
  if (d.note) return String(d.note);
  if (e.ref_type === "finding")
    return `${d.dll ?? "?"}: ${(d.functions ?? []).join(", ")}`;
  if (e.ref_type === "runtime_event")
    return (
      `${d.category ?? "?"}` +
      (d.matched_argument
        ? ` - matched "${d.matched_argument}"`
        : " - no argument matched a static indicator") +
      (d.run_id != null ? ` - run #${d.run_id}` : "")
    );
  return JSON.stringify(d).slice(0, 200);
}

// Where an evidence reference can be inspected.
const EV_TARGET: Record<string, string> = {
  finding: "Evidence Explorer",
  runtime_event: "Runtime Analysis",
  analysis_run: "Runtime Analysis",
  sample: "Evidence Explorer",
};

function HypothesisCard({
  h,
  onState,
  onEvidenceNav,
}: {
  h: Hypothesis;
  onState: (id: number, state: string) => void;
  onEvidenceNav?: (e: any) => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="card hypcard">
      <button className="hyphead" onClick={() => setOpen(!open)}>
        <span className={`chev ${open ? "open" : ""}`}>
          <Icon name="chevron" size={12} />
        </span>
        <b>{h.kind}</b>
        <StateChip state={h.state} />
        <span className="note">
          {h.source} · confidence {h.confidence}
        </span>
      </button>
      <div className="hypxpl">{h.explanation}</div>
      {open && (
        <>
          <div className="note" style={{ margin: "6px 0" }}>
            Confidence basis: {h.confidence_basis}
          </div>
          {h.evidence.length === 0 ? (
            <div className="note">
              No evidence links recorded for this hypothesis yet.
            </div>
          ) : (
            <div className="evtree">
              {h.evidence.map((e: any) => (
                <button
                  key={e.id}
                  className="evrow evlink"
                  title={`Open in ${EV_TARGET[e.ref_type] ?? "Evidence Explorer"}`}
                  onClick={() => onEvidenceNav?.(e)}
                >
                  <span
                    className={`chip ${
                      e.direction === "supporting"
                        ? "ok"
                        : e.direction === "contradicting"
                        ? "bad"
                        : "warn"
                    }`}
                  >
                    {e.direction}
                  </span>{" "}
                  <span className="evop mono">
                    {e.ref_type} #{e.ref_id}
                  </span>{" "}
                  <span className="note">{evDetail(e)}</span>
                </button>
              ))}
            </div>
          )}
          {h.state === "proposed" && (
            <div className="btnrow">
              <button
                className="act"
                onClick={() => onState(h.id, "confirmed")}
              >
                Confirm (analyst conclusion)
              </button>
              <button
                className="act danger"
                onClick={() => onState(h.id, "rejected")}
              >
                Reject
              </button>
            </div>
          )}
        </>
      )}
    </div>
  );
}

export function BehavioralView({
  sample,
  findings,
  onRan,
  onEvidenceNav,
}: {
  sample: Sample | null;
  findings: Finding[];
  onRan?: () => void;
  onEvidenceNav?: (e: any) => void;
}) {
  const [hyps, setHyps] = useState<Hypothesis[]>([]);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    if (!sample) {
      setHyps([]);
      return;
    }
    api.hypotheses(sample.id).then(setHyps).catch((e) => setError(String(e)));
  }, [sample?.id]);
  useEffect(load, [load]);

  const caps = findings.filter((f) => f.kind === "capabilities").pop()?.data;
  const yara = findings.filter((f) => f.kind === "yara_matches").pop()?.data;

  if (!sample)
    return (
      <div className="empty">
        Select a sample to review behavioral analysis.
      </div>
    );

  const setState = (id: number, state: string) =>
    api.setHypothesisState(id, state).then(load).catch((e) => setError(String(e)));

  return (
    <>
      <AnalysisActions sample={sample} only={["rules"]} onRan={onRan} />
      <div className="ws-padded">
      {error && <div className="banner warn">{error}</div>}

      <div className="seclabel">Behavioral hypotheses</div>
      {hyps.length === 0 ? (
        <div className="empty">
          No hypotheses for this sample.
          <span className="empty-hint">
            Hypotheses are proposed by correlation over static and runtime
            evidence. Correlation has not produced any here, and dynamic
            analysis has never run - that absence is shown, not filled.
          </span>
        </div>
      ) : (
        hyps.map((h) => (
          <HypothesisCard
            key={h.id}
            h={h}
            onState={setState}
            onEvidenceNav={onEvidenceNav}
          />
        ))
      )}

      <div className="seclabel">Static capability indicators</div>
      {caps?.capabilities?.length ? (
        <div className="card">
          {caps.capabilities.map((c: any, i: number) => (
            <div key={i} className="caprow">
              <div className="row">
                <b>{c.name ?? c.capability}</b>
                {(c.attck ?? []).map((t: string) => (
                  <span key={t} className="badge attck">{t}</span>
                ))}
              </div>
              {c.evidence && (
                <div className="note">{condToStr(c.evidence)}</div>
              )}
            </div>
          ))}
          <div className="note" style={{ marginTop: 8 }}>
            Capability matches are static indicators from rules; they are not
            observed behavior.
          </div>
        </div>
      ) : (
        <div className="empty">
          No capability matches.
          <span className="empty-hint">
            Run "Rules" from the header to match capability rules against the
            sample's static evidence.
          </span>
        </div>
      )}

      {yara && (
        <>
          <div className="seclabel">Rule matches (YARA)</div>
          <div className="card">
            {(yara.matches ?? []).length === 0 ? (
              <div className="note">
                No YARA rules matched ({yara.rules_loaded ?? 0} loaded).
              </div>
            ) : (
              (yara.matches ?? []).map((m: any, i: number) => (
                <div key={i} className="caprow mono">{m.rule ?? JSON.stringify(m)}</div>
              ))
            )}
          </div>
        </>
      )}
    </div>
    </>
  );
}

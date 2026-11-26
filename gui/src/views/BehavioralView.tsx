import React, { useCallback, useEffect, useState } from "react";
import { api } from "../lib/bridge";
import { Finding, Sample } from "../lib/types";
import { Icon } from "../icons";
import { AnalysisActions } from "../ui";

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
  const cls =
    state === "confirmed" ? "ok" : state === "rejected" ? "bad" : "warn";
  return <span className={`chip ${cls}`}>{state}</span>;
}

function HypothesisCard({
  h,
  onState,
}: {
  h: Hypothesis;
  onState: (id: number, state: string) => void;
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
                <div key={e.id} className="evrow">
                  <span
                    className={`chip ${
                      e.direction === "supports"
                        ? "ok"
                        : e.direction === "contradicts"
                        ? "bad"
                        : ""
                    }`}
                  >
                    {e.direction}
                  </span>{" "}
                  <span className="evop mono">
                    {e.ref_type} #{e.ref_id}
                  </span>{" "}
                  <span className="note">{e.note}</span>
                </div>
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
}: {
  sample: Sample | null;
  findings: Finding[];
  onRan?: () => void;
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
          <HypothesisCard key={h.id} h={h} onState={setState} />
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

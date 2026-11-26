import React from "react";
import { Finding } from "../lib/types";

function latest(findings: Finding[], kind: string) {
  const f = findings.filter((x) => x.kind === kind);
  return f.length ? f[f.length - 1].data : null;
}

function EvidenceTree({ ev }: { ev: any }) {
  if (ev == null || typeof ev !== "object") return <span>{String(ev)}</span>;
  const [k, v] = Object.entries(ev)[0] as [string, any];
  if (k === "and" || k === "or") {
    return (
      <div className="evtree">
        <span className="evop">{k}</span>
        <ul>
          {v.map((sub: any, i: number) => (
            <li key={i}><EvidenceTree ev={sub} /></li>
          ))}
        </ul>
      </div>
    );
  }
  return (
    <span>
      <span className="evop">{k}</span> <span className="mono">{String(v)}</span>
    </span>
  );
}

// Behavioral Analysis workspace: capalite capabilities with ATT&CK and
// the exact evidence that matched, plus yaralite matches. Indicators,
// never proof.
export function CapabilitiesView({ findings }: { findings: Finding[] }) {
  const caps = latest(findings, "capabilities");
  const yara = latest(findings, "yara_matches");
  if (!caps && !yara)
    return (
      <div className="empty">
        No rule runs yet. Run "rules" from the sample bar.
      </div>
    );
  return (
    <>
      <h1>Behavioral Analysis</h1>
      <p className="note">
        Capabilities and matches are indicators over static evidence. They
        are never proof of behavior.
      </p>
      {caps && (
        <div className="card">
          <h3>Capabilities ({caps.capabilities?.length ?? 0})</h3>
          {(caps.capabilities ?? []).map((c: any, i: number) => (
            <div key={i} className="caprow">
              <div>
                <strong>{c.capability}</strong>{" "}
                <span className="note">{c.namespace}</span>{" "}
                {(c.attck ?? []).map((t: string) => (
                  <span key={t} className="badge attck">{t}</span>
                ))}
              </div>
              <div className="note">{c.description}</div>
              <details>
                <summary>evidence</summary>
                <EvidenceTree ev={c.evidence} />
              </details>
            </div>
          ))}
        </div>
      )}
      {yara && (
        <div className="card">
          <h3>YARA matches ({yara.matches?.length ?? 0})</h3>
          {(yara.matches ?? []).map((m: any, i: number) => (
            <div key={i} className="caprow">
              <div>
                <strong>{m.rule}</strong>{" "}
                {(m.tags ?? []).map((t: string) => (
                  <span key={t} className="badge">{t}</span>
                ))}
              </div>
              <div className="note">{m.meta?.description}</div>
              {Object.keys(m.matched_strings ?? {}).length > 0 && (
                <details>
                  <summary>matched strings</summary>
                  <pre className="mono">
                    {JSON.stringify(m.matched_strings, null, 2)}
                  </pre>
                </details>
              )}
            </div>
          ))}
        </div>
      )}
    </>
  );
}

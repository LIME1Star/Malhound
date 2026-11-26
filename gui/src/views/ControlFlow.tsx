import React, { useEffect, useState } from "react";
import { api } from "../lib/bridge";
import { Finding, Sample } from "../lib/types";

function latest(findings: Finding[], kind: string) {
  const f = findings.filter((x) => x.kind === kind);
  return f.length ? f[f.length - 1].data : null;
}

// Control Flow workspace: CFG summary, coverage accounting, jump tables,
// and a per-function block listing. Unreached bytes are shown as
// unreached, never rendered as code.
export function ControlFlow({
  sample,
  findings,
}: {
  sample: Sample | null;
  findings: Finding[];
}) {
  const summary = latest(findings, "cfg_summary");
  const [cfg, setCfg] = useState<any>(null);
  const [fnSel, setFnSel] = useState<string>("");

  useEffect(() => {
    if (!sample) return;
    api.getCfg(sample.id).then((c) => setCfg(c.available ? c : null))
      .catch(() => setCfg(null));
  }, [sample?.id, findings.length]);

  if (!summary)
    return (
      <div className="empty">
        No control-flow analysis yet. Run "recursive disasm" from the sample
        bar.
      </div>
    );

  const cov = summary.coverage ?? {};
  const blocks = cfg?.blocks ?? [];
  const edges = cfg?.edges ?? [];
  const selFn = (cfg?.functions ?? []).find((f: any) => f.va === fnSel);
  const blockByStart = new Map<string, any>(blocks.map((b: any) => [b.start, b]));
  const fnBlocks = selFn
    ? (selFn.blocks ?? [])
        .map((start: string) => blockByStart.get(start))
        .filter(Boolean)
    : [];
  const edgeCountByFrom = new Map<string, number>();
  for (const e of edges)
    edgeCountByFrom.set(e.from, (edgeCountByFrom.get(e.from) ?? 0) + 1);

  return (
    <>
      <h1>Control Flow</h1>
      <div className="card">
        <h3>Summary</h3>
        <table><tbody>
          <tr><td>functions</td><td>{cfg?.functions?.length ?? summary.functions?.length ?? 0}</td></tr>
          <tr><td>basic blocks</td><td>{summary.block_count ?? summary.blocks ?? blocks.length}</td></tr>
          <tr><td>edges</td><td>{summary.edge_count ?? summary.edges ?? edges.length}</td></tr>
          <tr><td>jump tables</td>
            <td>{summary.jump_tables?.length ?? 0}</td></tr>
        </tbody></table>
        {cov.total_bytes != null || cov.executable_bytes != null ? (
          <div style={{ marginTop: ".5rem" }}>
            reached {cov.reached_bytes ?? 0} /{" "}
            {cov.executable_bytes ?? cov.total_bytes} executable bytes (
            {Math.round((cov.reached_fraction ?? 0) * 1000) / 10}%)
            <div className="covbar">
              <div
                style={{
                  width: `${(cov.reached_fraction ?? 0) * 100}%`,
                }}
              />
            </div>
            <div className="note">{cov.note}</div>
          </div>
        ) : null}
      </div>
      {(summary.limitations ?? []).length > 0 && (
        <div className="card">
          <h3>Limitations</h3>
          {summary.limitations.map((l: string, i: number) => (
            <div key={i} className="warn">{l}</div>
          ))}
        </div>
      )}
      {cfg && (
        <div className="card">
          <h3>Functions</h3>
          <select value={fnSel} onChange={(e) => setFnSel(e.target.value)}>
            <option value="">— pick a function —</option>
            {(cfg?.functions ?? []).slice(0, 2000).map((f: any) => (
              <option key={f.va} value={f.va}>
                {f.va} {f.kind} {f.candidate ? "(candidate)" : ""}
              </option>
            ))}
          </select>
          {fnSel && (
            <table style={{ marginTop: ".6rem" }}>
              <thead>
                <tr><th>block</th><th>end</th><th>out edges</th></tr>
              </thead>
              <tbody>
                {fnBlocks.map((b: any) => (
                  <tr key={b.start}>
                    <td className="mono">{b.start}</td>
                    <td className="mono">{b.end}</td>
                    <td>{edgeCountByFrom.get(b.start) ?? 0}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </>
  );
}

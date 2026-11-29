import React, { useEffect, useState } from "react";
import { FIXTURE } from "../lib/fixture";
import { api } from "../lib/bridge";

// Run diff view (P8 / M4). Compares two dynamic runs through the
// orchestrator's diff_runs action: common behaviors with per-run
// counts, behaviors unique to each run, and argument-level diffs for
// shared operations. The backend's limitations are shown verbatim -
// this view is descriptive, never a verdict.

interface RunRow {
  id: number;
  status: string;
  vm_profile: string;
}

function BehaviorTable({
  title,
  rows,
}: {
  title: string;
  rows: { category: string; operation: string; count_a: number; count_b: number }[];
}) {
  return (
    <div className="diffgroup">
      <h4>
        {title} <span className="chip">{rows.length}</span>
      </h4>
      {rows.length === 0 && <div className="empty">none</div>}
      {rows.map((r, i) => (
        <div key={i} className="diffrow mono">
          <span className="evcat">{r.category}</span>
          <span className="diffop">{r.operation}</span>
          <span className="diffcounts">
            {r.count_a} / {r.count_b}
          </span>
        </div>
      ))}
    </div>
  );
}

export function RunDiff({ runs }: { runs: RunRow[] }) {
  const [a, setA] = useState<number | null>(null);
  const [b, setB] = useState<number | null>(null);
  const [out, setOut] = useState<any | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  // Fixture previews may preselect a pair and auto-run the diff.
  useEffect(() => {
    const fx = FIXTURE;
    if (fx?.initialDiffA != null && fx?.initialDiffB != null) {
      setA(fx.initialDiffA);
      setB(fx.initialDiffB);
      api
        .diffRuns(fx.initialDiffA, fx.initialDiffB)
        .then(setOut)
        .catch(() => {});
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runs.length]);

  const runDiff = () => {
    if (a == null || b == null) return;
    setBusy(true);
    setErr("");
    api
      .diffRuns(a, b)
      .then(setOut)
      .catch((e) => {
        setOut(null);
        setErr(String(e));
      })
      .finally(() => setBusy(false));
  };

  return (
    <div className="card">
      <h3>Run diff</h3>
      <div className="diffctl">
        <select
          value={a ?? ""}
          onChange={(e) => setA(e.target.value ? Number(e.target.value) : null)}
        >
          <option value="">run A…</option>
          {runs.map((r) => (
            <option key={r.id} value={r.id}>
              #{r.id} {r.status} ({r.vm_profile})
            </option>
          ))}
        </select>
        <select
          value={b ?? ""}
          onChange={(e) => setB(e.target.value ? Number(e.target.value) : null)}
        >
          <option value="">run B…</option>
          {runs.map((r) => (
            <option key={r.id} value={r.id}>
              #{r.id} {r.status} ({r.vm_profile})
            </option>
          ))}
        </select>
        <button
          disabled={a == null || b == null || a === b || busy}
          onClick={runDiff}
        >
          {busy ? "diffing…" : "Diff runs"}
        </button>
      </div>
      {runs.length < 2 && (
        <div className="empty">
          A diff needs two recorded runs for this sample. Runs only exist
          after real executions inside your verified VM - none are
          simulated.
        </div>
      )}
      {err && <div className="banner warn">{err}</div>}
      {out && (
        <div className="diffresult">
          <div className="diffmeta">
            run #{out.run_a} vs #{out.run_b} -{" "}
            {out.same_sample ? "same sample" : "different samples"} -{" "}
            {out.events_a} events / {out.events_b} events
          </div>
          <BehaviorTable title="In both runs" rows={out.common} />
          <BehaviorTable title={`Only in run #${out.run_a}`} rows={out.only_a} />
          <BehaviorTable title={`Only in run #${out.run_b}`} rows={out.only_b} />
          {out.arg_diffs.length > 0 && (
            <div className="diffgroup">
              <h4>
                Argument differences <span className="chip">{out.arg_diffs.length}</span>
              </h4>
              {out.arg_diffs.map((d: any, i: number) => (
                <div key={i} className="argdiff">
                  <div className="mono">
                    {d.category} {d.operation}
                  </div>
                  {d.args_only_a.length > 0 && (
                    <div className="argcol">
                      <span className="argtag">only A</span>
                      {d.args_only_a.map((x: string, j: number) => (
                        <div key={j} className="argval mono">{x}</div>
                      ))}
                      {d.args_only_a_truncated && (
                        <div className="empty">… truncated at 50</div>
                      )}
                    </div>
                  )}
                  {d.args_only_b.length > 0 && (
                    <div className="argcol">
                      <span className="argtag">only B</span>
                      {d.args_only_b.map((x: string, j: number) => (
                        <div key={j} className="argval mono">{x}</div>
                      ))}
                      {d.args_only_b_truncated && (
                        <div className="empty">… truncated at 50</div>
                      )}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
          <div className="limits">
            {out.limitations.map((l: string, i: number) => (
              <div key={i} className="limit">{l}</div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

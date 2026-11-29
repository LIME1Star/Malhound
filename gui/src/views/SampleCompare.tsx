import React, { useEffect, useState } from "react";
import { FIXTURE } from "../lib/fixture";
import { api } from "../lib/bridge";

// Cross-sample comparison view (P10 / M4). One click compares every
// sample in the investigation through the orchestrator's
// compare_samples action: shared imports, strings, IOCs, YARA hits and
// capabilities, each with the sharing samples named. Shared values are
// resemblance, not conclusions - the backend's notes are shown
// verbatim.

function SharedList({
  title,
  entries,
  sampleNames,
}: {
  title: string;
  entries: { value: string; samples: number[] }[];
  sampleNames: Record<number, string>;
}) {
  return (
    <div className="diffgroup">
      <h4>
        {title} <span className="chip">{entries.length}</span>
      </h4>
      {entries.length === 0 && <div className="empty">none shared</div>}
      {entries.map((e, i) => (
        <div key={i} className="diffrow mono">
          <span className="diffop">{e.value}</span>
          <span className="diffcounts">
            {e.samples.map((s) => sampleNames[s] ?? `#${s}`).join(", ")}
          </span>
        </div>
      ))}
    </div>
  );
}

export function SampleCompare({ invId }: { invId: number | null }) {
  const [out, setOut] = useState<any | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  // Fixture previews may auto-run the comparison.
  useEffect(() => {
    const fx = FIXTURE;
    if (fx?.initialCompare && invId) {
      api
        .compareInvestigation(invId)
        .then((res) => {
          if (res && res.available !== false) setOut(res.comparison);
        })
        .catch(() => {});
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [invId]);

  const compare = () => {
    if (!invId) return;
    setBusy(true);
    setErr("");
    api
      .compareInvestigation(invId)
      .then((res) => {
        if (res.available === false) {
          setOut(null);
          setErr(res.note ?? "comparison unavailable");
        } else {
          setOut(res.comparison);
        }
      })
      .catch((e) => {
        setOut(null);
        setErr(String(e));
      })
      .finally(() => setBusy(false));
  };

  const names: Record<number, string> = {};
  for (const s of out?.samples ?? []) names[s.id] = s.file_name;

  return (
    <div className="card">
      <h3>Cross-sample comparison</h3>
      <div className="diffctl">
        <button disabled={!invId || busy} onClick={compare}>
          {busy ? "comparing…" : "Compare all samples in this investigation"}
        </button>
      </div>
      {err && <div className="empty">{err}</div>}
      {out && (
        <div className="diffresult">
          <div className="diffmeta">
            {out.samples.map((s: any) => s.file_name).join(" vs ")}
          </div>
          {out.string_table_missing_for.length > 0 && (
            <div className="banner warn">
              no string table for{" "}
              {out.string_table_missing_for
                .map((s: number) => names[s] ?? `#${s}`)
                .join(", ")}{" "}
              - that sample contributes no string evidence; run static
              analysis first
            </div>
          )}
          <SharedList title="Shared imports" entries={out.shared_imports} sampleNames={names} />
          {Object.keys(out.shared_iocs).length > 0 &&
            Object.entries(out.shared_iocs).map(([cat, entries]: [string, any]) => (
              <SharedList
                key={cat}
                title={`Shared IOCs - ${cat}`}
                entries={entries}
                sampleNames={names}
              />
            ))}
          <SharedList
            title="Shared YARA rule hits"
            entries={out.shared_yara_rules}
            sampleNames={names}
          />
          <SharedList
            title="Shared capabilities"
            entries={out.shared_capabilities}
            sampleNames={names}
          />
          <SharedList
            title={`Shared strings${out.shared_strings_truncated ? " (first 200)" : ""}`}
            entries={out.shared_strings}
            sampleNames={names}
          />
          <div className="limits">
            {out.notes.map((n: string, i: number) => (
              <div key={i} className="limit">{n}</div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

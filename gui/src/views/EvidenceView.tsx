import React, { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/bridge";
import { Finding, Sample } from "../lib/types";
import { Icon } from "../icons";
import { AnalysisActions } from "../ui";

// Evidence Explorer: every finding the pipeline recorded for the sample,
// browsable and searchable, with its source stage, kind and time. Findings
// are tool-generated observations; analyst notes can be attached to any of
// them. Recovered strings carry the standing caveat that presence is not
// runtime use.

const STAGE_ORDER = [
  "structure", "imports", "exports", "strings", "entropy",
  "disasm", "rules", "unpack", "correlation", "dynamic",
];

function summarize(f: Finding): string {
  const d = f.data ?? {};
  switch (f.kind) {
    case "pe_parse_status":
      return `PE parse: ${d.status}`;
    case "pe_structure":
      return `${d.machine}, ${d.sections} sections, ${d.imports} imported DLLs, ${d.exports} exports`;
    case "elf_parse_status":
      return `ELF parse: ${d.status}, ${d.anomaly_count} anomalies`;
    case "elf_structure":
      return `${d.machine} ELF${d.class}, ${d.sections} sections, ${d.imports} imported symbols${d.stripped ? ", stripped" : ""}`;
    case "imported_symbol":
      return `${d.name} (${d.bind ?? ""})`;
    case "deb_package":
      return `${d.control?.Package ?? "?"} ${d.control?.Version ?? ""}, ${d.contents_total ?? 0} files`;
    case "imported_dll":
      return `${d.dll} - ${(d.functions ?? []).length} functions`;
    case "string_table":
      return `${d.count} strings extracted`;
    case "decoded_strings":
      return `xor ${(d.xor_findings ?? []).length}, stack ${
        (d.stack_strings ?? []).length
      } recovered`;
    case "xor_decode":
    case "stack_strings":
      return `${d.count ?? 0} recovered`;
    case "entropy_summary":
      return `file entropy ${d.file_entropy}`;
    case "pe_deep":
      return `overlay ${d.overlay?.present ? "present" : "none"}, cert ${
        d.certificate?.signed ? "signed" : "none"
      }, .NET ${d.dotnet?.is_dotnet ? "yes" : "no"}`;
    case "disassembly_summary":
      return `${
        Array.isArray(d.functions) ? d.functions.length : d.functions
      } functions, ${d.instruction_count} instructions`;
    case "cfg_summary":
      return `coverage ${d.coverage?.reached_fraction != null
        ? (d.coverage.reached_fraction * 100).toFixed(1) + "%"
        : "?"}${d.coverage?.mode === "linear_sweep"
        ? " (linear sweep, not reachability)"
        : ""}, ${
        Array.isArray(d.jump_tables) ? d.jump_tables.length : d.jump_tables ?? 0
      } jump tables`;
    case "yara_matches":
      return `${(d.matches ?? []).length} matches (${d.rules_loaded} rules loaded)`;
    case "capabilities":
      return `${(d.capabilities ?? []).length} capability indicators`;
    case "recursive_unpack":
      return `${Object.values(d.iocs_merged ?? {}).reduce(
        (a: number, v: any) => a + (Array.isArray(v) ? v.length : 0),
        0
      )} IOCs merged, ${(d.passwords_verified ?? []).length} passwords verified`;
    default:
      return "";
  }
}

function FindingRow({
  f,
  sample,
  focused,
}: {
  f: Finding;
  sample: Sample;
  focused?: boolean;
}) {
  const [open, setOpen] = useState(!!focused);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (focused) ref.current?.scrollIntoView({ block: "center" });
  }, [focused]);
  const [notes, setNotes] = useState<any[] | null>(null);
  const [draft, setDraft] = useState("");

  const toggle = () => {
    const next = !open;
    setOpen(next);
    if (next && notes === null) {
      api
        .listAnnotations("finding", f.id)
        .then(setNotes)
        .catch(() => setNotes([]));
    }
  };

  return (
    <div className={"finding" + (focused ? " focus" : "")} ref={ref}>
      <button className="finding-head" onClick={toggle}>
        <span className={`chev ${open ? "open" : ""}`}>
          <Icon name="chevron" size={12} />
        </span>
        <span className="chip info">{f.stage}</span>
        <span className="finding-kind">{f.kind}</span>
        <span className="note finding-sum">{summarize(f)}</span>
        <span className="note finding-ts">
          {new Date(f.created_at * 1000).toLocaleString()}
        </span>
      </button>
      {open && (
        <div className="finding-body">
          <pre className="finding-json">
            {JSON.stringify(f.data, null, 2)}
          </pre>
          <div className="finding-notes">
            <div className="note" style={{ marginBottom: 4 }}>
              Analyst notes on this finding
            </div>
            {(notes ?? []).map((n) => (
              <div key={n.id} className="caprow">
                <div className="note">
                  {new Date(n.created_at * 1000).toLocaleString()}
                </div>
                <div>{n.body}</div>
              </div>
            ))}
            <div className="row">
              <input
                placeholder="add an analyst note…"
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                style={{ flex: 1 }}
              />
              <button
                className="act"
                disabled={!draft}
                onClick={() =>
                  api
                    .addAnnotation("finding", f.id, draft)
                    .then(() => {
                      setDraft("");
                      return api.listAnnotations("finding", f.id);
                    })
                    .then(setNotes)
                }
              >
                Add note
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function EvidenceView({
  sample,
  findings,
  onRan,
  focusFindingId,
}: {
  sample: Sample | null;
  findings: Finding[];
  onRan?: () => void;
  focusFindingId?: number | null;
}) {
  const [stageFilter, setStageFilter] = useState<string>("");
  const [q, setQ] = useState("");

  const stages = useMemo(() => {
    const present = new Set(findings.map((f) => f.stage));
    return STAGE_ORDER.filter((s) => present.has(s)).concat(
      [...present].filter((s) => !STAGE_ORDER.includes(s))
    );
  }, [findings]);

  const rows = useMemo(() => {
    let r = findings;
    if (stageFilter) r = r.filter((f) => f.stage === stageFilter);
    if (q) {
      const needle = q.toLowerCase();
      r = r.filter(
        (f) =>
          f.kind.toLowerCase().includes(needle) ||
          JSON.stringify(f.data).toLowerCase().includes(needle)
      );
    }
    return [...r].sort((a, b) => b.created_at - a.created_at);
  }, [findings, stageFilter, q]);

  if (!sample)
    return (
      <div className="empty">Select a sample to browse its evidence.</div>
    );

  return (
    <>
      <AnalysisActions sample={sample} only={["strdec"]} onRan={onRan} />
      <div className="ws-padded">
      <div className="row" style={{ marginBottom: 12 }}>
        <input
          placeholder="search evidence…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          style={{ width: 280 }}
        />
        {stages.map((s) => (
          <button
            key={s}
            className={`act ${stageFilter === s ? "primary" : ""}`}
            onClick={() => setStageFilter(stageFilter === s ? "" : s)}
          >
            {s}
          </button>
        ))}
        <span className="note" style={{ marginLeft: "auto" }}>
          {rows.length} of {findings.length} findings
        </span>
      </div>
      {findings.length === 0 ? (
        <div className="empty">
          No evidence recorded for this sample yet.
          <span className="empty-hint">
            Run the static pipeline from the header. Every stage records its
            findings here, and a stage with no results is reported as a gap
            on Investigation Home, never silently dropped.
          </span>
        </div>
      ) : rows.length === 0 ? (
        <div className="empty">Nothing matches this filter.</div>
      ) : (
        <div className="card" style={{ padding: "4px 12px" }}>
          {rows.map((f) => (
            <FindingRow
              key={f.id}
              f={f}
              sample={sample}
              focused={f.id === focusFindingId}
            />
          ))}
        </div>
      )}
      <div className="note">
        Findings are tool-generated observations. Recovered strings and
        indicators are evidence of content, never proof of runtime behavior.
      </div>
    </div>
    </>
  );
}

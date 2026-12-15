import React, { useEffect, useRef, useState } from "react";
import { api } from "../lib/bridge";
import { Finding, Sample } from "../lib/types";
import { Icon, IconName } from "../icons";
import { Activity } from "../motion";

// IDA-style global chrome: menu bar, icon toolbar, navigation band, and
// workspace tab strip. Every menu entry and toolbar button runs a real
// orchestrator action or navigates to a real workspace - no dead items.

export interface WorkspaceDef {
  title: string;
  icon: IconName;
}

function Menu({
  label,
  items,
  open,
  onOpen,
  onHover,
}: {
  label: string;
  items: { label: string; run?: () => void; disabled?: boolean; hint?: string }[];
  open: boolean;
  onOpen: (v: boolean) => void;
  onHover: () => void;
}) {
  return (
    <div className={"menu" + (open ? " open" : "")}>
      <button
        className="menu-btn"
        onClick={() => onOpen(!open)}
        onMouseEnter={onHover}
      >
        {label}
      </button>
      {open && (
        <div className="menu-pop">
          {items.map((it) => (
            <button
              key={it.label}
              className="menu-item"
              disabled={it.disabled}
              title={it.hint}
              onClick={() => {
                onOpen(false);
                it.run?.();
              }}
            >
              {it.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export function MenuBar({
  workspaces,
  ws,
  onNav,
  sample,
  onRan,
}: {
  workspaces: WorkspaceDef[];
  ws: string;
  onNav: (w: string) => void;
  sample: Sample | null;
  onRan: () => void;
}) {
  const [open, setOpen] = useState<string>("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const close = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen("");
    };
    window.addEventListener("mousedown", close);
    return () => window.removeEventListener("mousedown", close);
  }, []);

  const run = (label: string, fn: (id: number) => Promise<any>) => {
    if (!sample || busy) return;
    setBusy(label);
    setError("");
    api
      .runAndWait(fn(sample.id))
      .then(onRan)
      .catch((e) => setError(String(e)))
      .finally(() => setBusy(""));
  };

  const analysis: [string, (id: number) => Promise<any>][] = [
    ["Run static pipeline", api.runStatic],
    ["Deep PE inspection", api.runDeepPe],
    ["Recursive disassembly", api.runRecursiveDisasm],
    ["Decode strings", api.runStringDecoding],
    ["Match rules", api.runRules],
  ];

  const menus: Record<string, { label: string; run?: () => void; disabled?: boolean; hint?: string }[]> = {
    File: [
      {
        label: "New investigation…",
        run: () => {
          const name = window.prompt("Investigation name");
          if (name) api.createInvestigation(name).then(onRan).catch(() => {});
        },
      },
      {
        label: "Import sample (Investigation Home)",
        run: () => onNav("Investigation Home"),
      },
      {
        label: "Export report (Report Viewer)",
        run: () => onNav("Report Viewer"),
      },
    ],
    Analysis: analysis.map(([label, fn]) => ({
      label: busy === label ? `${label} - running…` : label,
      run: () => run(label, fn),
      disabled: !sample || !!busy,
      hint: sample ? `Run on ${sample.file_name}` : "Select a sample first",
    })),
    View: workspaces.map((w) => ({
      label: (w.title === ws ? "✓ " : "   ") + w.title,
      run: () => onNav(w.title),
    })),
    Runtime: [
      {
        label: "Runtime Analysis workspace",
        run: () => onNav("Runtime Analysis"),
        hint: "Dynamic runs, isolation verification, timelines",
      },
    ],
    Help: [
      {
        label: "Static analysis never executes the sample",
        disabled: true,
      },
    ],
  };

  return (
    <div className="menubar" ref={ref}>
      {Object.entries(menus).map(([label, items]) => (
        <Menu
          key={label}
          label={label}
          items={items}
          open={open === label}
          onOpen={(v) => setOpen(v ? label : "")}
          onHover={() => open && setOpen(label)}
        />
      ))}
      {error && (
        <span className="bad" style={{ fontSize: 12, marginLeft: 12 }} title={error}>
          action failed: {error.slice(0, 80)}
        </span>
      )}
    </div>
  );
}

const TB_ACTIONS: [string, IconName, string, (id: number) => Promise<any>][] = [
  ["static", "play", "Run static pipeline", api.runStatic],
  ["deep", "expand", "Deep PE inspection", api.runDeepPe],
  ["cfg", "control-flow", "Recursive disassembly", api.runRecursiveDisasm],
  ["strdec", "filter", "Decode strings", api.runStringDecoding],
  ["rules", "warning", "Match rules", api.runRules],
];

export function ToolBar({
  sample,
  onSample,
  invId,
  onInv,
  onRan,
}: {
  sample: Sample | null;
  onSample: (s: Sample | null) => void;
  invId: number | null;
  onInv: (id: number | null) => void;
  onRan: () => void;
}) {
  const [busy, setBusy] = useState("");
  const [actionError, setActionError] = useState("");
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
    <div className="toolband">
      {TB_ACTIONS.map(([key, icon, tip, fn]) => (
        <button
          key={key}
          className="toolbtn"
          title={sample ? `${tip} (${sample.file_name})` : `${tip} - select a sample first`}
          disabled={!sample || !!busy}
          onClick={() => {
            if (!sample) return;
            setBusy(key);
            setActionError("");
            api
              .runAndWait(fn(sample.id))
              .then(onRan)
              .catch((e) => setActionError(String(e)))
              .finally(() => setBusy(""));
          }}
        >
          {busy === key ? <Icon name="refresh" size={15} /> : <Icon name={icon} size={15} />}
        </button>
      ))}
      {busy && (
        <Activity
          name="analysing"
          label={(TB_ACTIONS.find(([k]) => k === busy)?.[2] ?? "analysis") + " running"}
        />
      )}
      <div className="tb-sep" />
      <select
        className="cb-select"
        title="Investigation"
        value={invId ?? ""}
        onChange={(e) => onInv(e.target.value ? Number(e.target.value) : null)}
      >
        {investigations.length === 0 && <option value="">no investigation</option>}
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
      {actionError && (
        <span className="bad" style={{ fontSize: 12 }} title={actionError}>
          action failed: {actionError.slice(0, 80)}
        </span>
      )}
    </div>
  );
}

// Navigation band: the sample's sections colored by measured entropy, with
// the recursive-disassembly coverage marker underneath. All values come
// from the entropy_summary and cfg_summary findings of the selected sample.
export function NavBand({ findings }: { findings: Finding[] }) {
  const ent = findings.filter((f) => f.kind === "entropy_summary").pop()?.data;
  const cov = findings.filter((f) => f.kind === "cfg_summary").pop()?.data
    ?.coverage;
  const sections: { name: string; entropy: number }[] = ent?.sections ?? [];
  if (sections.length === 0)
    return <div className="navband empty-band">no sample loaded</div>;
  const color = (e: number) =>
    e >= 7.2 ? "#b3563f" : e >= 6.0 ? "#c2923c" : "#3f7f6a";
  return (
    <div className="navband">
      {sections.map((s) => (
        <div
          key={s.name}
          className="navseg"
          style={{ background: color(s.entropy) }}
          title={`${s.name} - entropy ${s.entropy} (entropy_summary finding)`}
        />
      ))}
      {cov?.reached_fraction != null && (
        <div
          className="navcov"
          style={{ width: `${cov.reached_fraction * 100}%` }}
          title={`disassembly coverage ${(cov.reached_fraction * 100).toFixed(
            1
          )}% of executable bytes (${cov.mode === "linear_sweep"
            ? "linear sweep: decoded bytes, not reachability"
            : cov.mode ?? "cfg_summary finding"})`}
        />
      )}
    </div>
  );
}

export function TabStrip({
  workspaces,
  ws,
  onNav,
}: {
  workspaces: WorkspaceDef[];
  ws: string;
  onNav: (w: string) => void;
}) {
  return (
    <div className="tabstrip">
      {workspaces.map((w) => (
        <button
          key={w.title}
          className={"wstab" + (w.title === ws ? " active" : "")}
          onClick={() => onNav(w.title)}
        >
          <Icon name={w.icon} size={14} />
          {w.title}
        </button>
      ))}
    </div>
  );
}

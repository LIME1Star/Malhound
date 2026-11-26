import React, { useCallback, useEffect, useState } from "react";
import { api } from "./lib/bridge";
import { Finding, Sample } from "./lib/types";
import { AppHeader, WorkspaceMeta } from "./views/AppHeader";
import { BinaryExplorer } from "./views/BinaryExplorer";
import { ControlFlow } from "./views/ControlFlow";
import { CodeWorkspace } from "./views/CodeWorkspace";
import { RuntimeWorkspace } from "./views/RuntimeWorkspace";
import { ReportWorkspace } from "./views/ReportWorkspace";
import { StringsView } from "./views/StringsView";
import { CapabilitiesView } from "./views/CapabilitiesView";
import { Icon, IconName } from "./icons";
import { InvestigationHome } from "./views/InvestigationHome";
import logoMark from "./assets/logo-mark.png";

// The eight PRD workspaces, grouped by phase of an investigation. Each is a
// thin view over the orchestrator bridge; analysis logic lives entirely in
// the C core and Python layers.
interface WsDef extends WorkspaceMeta {
  icon: IconName;
  group: string;
}

const GROUPS: { label: string; items: WsDef[] }[] = [
  {
    label: "Overview",
    items: [
      {
        title: "Investigation Home",
        sub: "Investigation overview, samples, and analysis status",
        icon: "home",
        group: "Overview",
      },
    ],
  },
  {
    label: "Static analysis",
    items: [
      {
        title: "Binary Explorer",
        sub: "PE structure, sections, imports, strings, and anomalies",
        icon: "binary",
        group: "Static analysis",
      },
      {
        title: "Disassembly",
        sub: "Functions, instructions, and the control-flow graph",
        icon: "disasm",
        group: "Static analysis",
      },
      {
        title: "Control Flow",
        sub: "Coverage, jump tables, and reachability for the CFG",
        icon: "graph",
        group: "Static analysis",
      },
    ],
  },
  {
    label: "Dynamic",
    items: [
      {
        title: "Runtime Analysis",
        sub: "Isolated VM execution, gated by isolation verification",
        icon: "runtime",
        group: "Dynamic",
      },
      {
        title: "Behavioral Analysis",
        sub: "Hypotheses, evidence, and capability indicators",
        icon: "behavior",
        group: "Dynamic",
      },
    ],
  },
  {
    label: "Results",
    items: [
      {
        title: "Evidence Explorer",
        sub: "All findings and decoded evidence for the sample",
        icon: "evidence",
        group: "Results",
      },
      {
        title: "Report Viewer",
        sub: "Investigation report preview and export",
        icon: "report",
        group: "Results",
      },
    ],
  },
];

type Workspace = string;

const META: Record<string, WsDef> = Object.fromEntries(
  GROUPS.flatMap((g) => g.items.map((i) => [i.title, i]))
);

export default function App() {
  // Fixture mode (static previews/tests) may seed the initial view.
  const fx = (typeof window !== "undefined"
    ? (window as any).__MALHOUND_FIXTURE__
    : null) ?? {};
  const [ws, setWs] = useState<Workspace>(
    fx.initialWorkspace ?? "Investigation Home"
  );
  const [sample, setSample] = useState<Sample | null>(
    fx.initialSample ?? null
  );
  const [invId, setInvId] = useState<number | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState<string>("");

  const refresh = useCallback(() => {
    if (!sample) {
      setFindings([]);
      return;
    }
    api
      .getFindings(sample.id)
      .then(setFindings)
      .catch((e) => setError(String(e)));
  }, [sample?.id]);

  useEffect(refresh, [refresh]);

  const byStage = (stage: string) => findings.filter((f) => f.stage === stage);
  const meta = META[ws] ?? GROUPS[0].items[0];

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <img src={logoMark} alt="MALHOUND" />
          <div className="brand-text">
            <div className="brand-name">MALHOUND</div>
            <div className="brand-sub">reverse-engineering workstation</div>
          </div>
        </div>
        <nav className="nav">
          {GROUPS.map((g) => (
            <div className="nav-group" key={g.label}>
              <div className="nav-group-label">{g.label}</div>
              {g.items.map((item) => (
                <button
                  key={item.title}
                  className={item.title === ws ? "active" : ""}
                  onClick={() => setWs(item.title)}
                  title={item.sub}
                >
                  <Icon name={item.icon} />
                  <span>{item.title}</span>
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-foot">static analysis never executes the sample</div>
      </aside>
      <div className="content">
        <AppHeader
          meta={meta}
          sample={sample}
          onSample={setSample}
          invId={invId}
          onInv={setInvId}
          onRan={refresh}
        />
        <main className="main">
          {error && <div className="banner warn">orchestrator: {error}</div>}
          {ws === "Investigation Home" && (
            <InvestigationHome
              invId={invId}
              onSample={setSample}
              onOpen={(w) => setWs(w)}
            />
          )}
          {ws === "Binary Explorer" && (
            <BinaryExplorer findings={byStage("structure")} />
          )}
          {ws === "Disassembly" && <CodeWorkspace sample={sample} />}
          {ws === "Control Flow" && (
            <ControlFlow sample={sample} findings={byStage("disasm")} />
          )}
          {ws === "Behavioral Analysis" && (
            <CapabilitiesView findings={byStage("rules")} />
          )}
          {ws === "Evidence Explorer" && (
            <StringsView findings={byStage("strings")} />
          )}
          {ws === "Runtime Analysis" && <RuntimeWorkspace sample={sample} />}
          {ws === "Report Viewer" && <ReportWorkspace sample={sample} />}
        </main>
      </div>
    </div>
  );
}

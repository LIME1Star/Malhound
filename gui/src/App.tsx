import React, { useCallback, useEffect, useState } from "react";
import { api } from "./lib/bridge";
import { Finding, Sample } from "./lib/types";
import { ContextBar } from "./views/ContextBar";
import { BinaryExplorer } from "./views/BinaryExplorer";
import { ControlFlow } from "./views/ControlFlow";
import { CodeWorkspace } from "./views/CodeWorkspace";
import { RuntimeWorkspace } from "./views/RuntimeWorkspace";
import { ReportWorkspace } from "./views/ReportWorkspace";
import { BehavioralView } from "./views/BehavioralView";
import { EvidenceView } from "./views/EvidenceView";
import { InvestigationHome } from "./views/InvestigationHome";
import { Icon, IconName } from "./icons";
import logoMark from "./assets/logo-mark.png";

// The eight PRD workspaces, in investigation order. Each is a thin view
// over the orchestrator bridge; analysis logic lives in the C core and
// Python orchestration layers.
interface WsDef {
  title: string;
  icon: IconName;
  group: number;
}

const WORKSPACES: WsDef[] = [
  { title: "Investigation Home", icon: "home", group: 0 },
  { title: "Binary Explorer", icon: "binary", group: 1 },
  { title: "Disassembly", icon: "disasm", group: 1 },
  { title: "Control Flow", icon: "graph", group: 1 },
  { title: "Runtime Analysis", icon: "runtime", group: 2 },
  { title: "Behavioral Analysis", icon: "behavior", group: 2 },
  { title: "Evidence Explorer", icon: "evidence", group: 3 },
  { title: "Report Viewer", icon: "report", group: 3 },
];

const WS_HINTS: Record<string, string> = {
  "Investigation Home": "investigation status and orientation",
  "Binary Explorer": "structured executable inspection",
  Disassembly: "code, functions, and the control-flow graph",
  "Control Flow": "graph navigation and block relationships",
  "Runtime Analysis": "isolated execution, gated by verification",
  "Behavioral Analysis": "hypotheses, evidence, conclusions",
  "Evidence Explorer": "evidence investigation and traceability",
  "Report Viewer": "investigation report",
};

export default function App() {
  // Fixture mode (static previews/tests) may seed the initial view.
  const fx = (typeof window !== "undefined"
    ? (window as any).__MALHOUND_FIXTURE__
    : null) ?? {};
  const [ws, setWs] = useState<string>(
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

  let lastGroup = -1;

  return (
    <div className="shell">
      <nav className="rail">
        <div className="rail-brand" title="MALHOUND">
          <img src={logoMark} alt="MALHOUND" />
        </div>
        {WORKSPACES.map((w) => {
          const sep = w.group !== lastGroup;
          lastGroup = w.group;
          return (
            <React.Fragment key={w.title}>
              {sep && <div className="rail-sep" />}
              <button
                className={`rail-btn ${w.title === ws ? "active" : ""}`}
                onClick={() => setWs(w.title)}
                title={`${w.title} - ${WS_HINTS[w.title]}`}
              >
                <Icon name={w.icon} size={18} />
              </button>
            </React.Fragment>
          );
        })}
      </nav>
      <div className="workarea">
        <ContextBar
          title={ws}
          sample={sample}
          onSample={setSample}
          invId={invId}
          onInv={setInvId}
        />
        <main className="workspace">
          {error && <div className="banner warn">orchestrator: {error}</div>}
          {ws === "Investigation Home" && (
            <InvestigationHome
              invId={invId}
              onSample={setSample}
              onOpen={(w) => setWs(w)}
            />
          )}
          {ws === "Binary Explorer" && (
            <BinaryExplorer
              sample={sample}
              findings={findings}
              onRan={refresh}
            />
          )}
          {ws === "Disassembly" && (
            <CodeWorkspace sample={sample} onRan={refresh} />
          )}
          {ws === "Control Flow" && (
            <ControlFlow sample={sample} findings={findings} />
          )}
          {ws === "Behavioral Analysis" && (
            <BehavioralView sample={sample} findings={findings} onRan={refresh} />
          )}
          {ws === "Evidence Explorer" && (
            <EvidenceView sample={sample} findings={findings} onRan={refresh} />
          )}
          {ws === "Runtime Analysis" && <RuntimeWorkspace sample={sample} />}
          {ws === "Report Viewer" && <ReportWorkspace sample={sample} />}
        </main>
        <footer className="statusbar">
          <span className="sb-item sb-brand">MALHOUND</span>
          {sample ? (
            <>
              <span className="sb-item">{sample.file_name}</span>
              <span className="sb-item mono" title={sample.sha256}>
                {sample.sha256.slice(0, 16)}…
              </span>
              <span className="sb-item">{findings.length} findings</span>
            </>
          ) : (
            <span className="sb-item">no sample selected</span>
          )}
          <span className="sb-item sb-right">
            static analysis never executes the sample
          </span>
        </footer>
      </div>
    </div>
  );
}

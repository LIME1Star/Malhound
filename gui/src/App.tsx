import React, { useCallback, useEffect, useState } from "react";
import { FIXTURE } from "./lib/fixture";
import { api } from "./lib/bridge";
import { Finding, Sample } from "./lib/types";
import { MenuBar, ToolBar, NavBand, TabStrip } from "./views/Chrome";
import { BinaryExplorer } from "./views/BinaryExplorer";
import { ControlFlow } from "./views/ControlFlow";
import { CodeWorkspace } from "./views/CodeWorkspace";
import { RuntimeWorkspace } from "./views/RuntimeWorkspace";
import { ReportWorkspace } from "./views/ReportWorkspace";
import { BehavioralView } from "./views/BehavioralView";
import { EvidenceView } from "./views/EvidenceView";
import { Splash } from "./views/Splash";
import { InvestigationHome } from "./views/InvestigationHome";
import { IconName } from "./icons";
import { applyTheme, getTheme, Theme } from "./lib/theme";
import logoMark from "./assets/logo-mark-t.png";

// The eight PRD workspaces, in investigation order. Each is a thin view
// over the orchestrator bridge; analysis logic lives in the C core and
// Python orchestration layers.
const WORKSPACES: { title: string; icon: IconName }[] = [
  { title: "Investigation Home", icon: "home" },
  { title: "Binary Explorer", icon: "binary" },
  { title: "Disassembly", icon: "disasm" },
  { title: "Control Flow", icon: "graph" },
  { title: "Runtime Analysis", icon: "runtime" },
  { title: "Behavioral Analysis", icon: "behavior" },
  { title: "Evidence Explorer", icon: "evidence" },
  { title: "Report Viewer", icon: "report" },
];

export default function App() {
  // Fixture mode (static previews/tests) may seed the initial view.
  const fx = (typeof window !== "undefined"
    ? FIXTURE
    : null) ?? {};
  const [theme, setTheme] = useState<Theme>(getTheme);
  const toggleTheme = () => {
    const next: Theme = theme === "light" ? "dark" : "light";
    applyTheme(next);
    setTheme(next);
  };
  const [ws, setWs] = useState<string>(
    fx.initialWorkspace ?? "Investigation Home"
  );
  const [sample, setSample] = useState<Sample | null>(
    fx.initialSample ?? null
  );
  const [invId, setInvId] = useState<number | null>(
    fx.initialInvId ?? null
  );
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState<string>("");
  // Where a clicked evidence row should land: the finding to highlight
  // in Evidence Explorer, or the run/event to show in Runtime Analysis.
  const [evFocus, setEvFocus] = useState<{
    findingId?: number;
    runId?: number;
    eventId?: number;
  } | null>(null);

  const onEvidenceNav = useCallback((e: any) => {
    const d = e.ref_detail || {};
    if (e.ref_type === "finding") {
      setEvFocus({ findingId: e.ref_id });
      setWs("Evidence Explorer");
    } else if (e.ref_type === "runtime_event") {
      setEvFocus({ runId: d.run_id ?? undefined, eventId: e.ref_id });
      setWs("Runtime Analysis");
    } else if (e.ref_type === "analysis_run") {
      setEvFocus({ runId: e.ref_id });
      setWs("Runtime Analysis");
    } else {
      setEvFocus(null);
      setWs("Evidence Explorer");
    }
  }, []);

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

  return (
    <div className="shell ida">
      <Splash />
      <div className="titleline">
        <img src={logoMark} alt="" className="tl-logo" />
        <span className="tl-name">MALHOUND</span>
        <MenuBar
          workspaces={WORKSPACES}
          ws={ws}
          onNav={setWs}
          sample={sample}
          onRan={refresh}
        />
        <button
          className="theme-toggle"
          onClick={toggleTheme}
          title={theme === "light" ? "Switch to dark theme" : "Switch to light theme"}
          aria-label={theme === "light" ? "Switch to dark theme" : "Switch to light theme"}
        >
          {theme === "light" ? (
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
              <path d="M13 9.5A5.5 5.5 0 1 1 6.5 3 4.5 4.5 0 0 0 13 9.5z" />
            </svg>
          ) : (
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
              <circle cx="8" cy="8" r="3" />
              <path d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1 1M11.6 11.6l1 1M3.4 12.6l1-1M11.6 4.4l1-1" />
            </svg>
          )}
          {theme === "light" ? "Dark" : "Light"}
        </button>
      </div>
      <ToolBar
        sample={sample}
        onSample={setSample}
        invId={invId}
        onInv={setInvId}
        onRan={refresh}
      />
      <NavBand findings={findings} />
      <TabStrip workspaces={WORKSPACES} ws={ws} onNav={setWs} />
      <main className="workspace">
        {error && <div className="banner warn">orchestrator: {error}</div>}
        {ws === "Investigation Home" && (
          <InvestigationHome
            invId={invId}
            sample={sample}
            onSample={setSample}
            onOpen={(w) => setWs(w)}
          />
        )}
        {ws === "Binary Explorer" && (
          <BinaryExplorer sample={sample} findings={findings} onRan={refresh} />
        )}
        {ws === "Disassembly" && (
          <CodeWorkspace sample={sample} onRan={refresh} />
        )}
        {ws === "Control Flow" && (
          <ControlFlow sample={sample} findings={findings} />
        )}
        {ws === "Behavioral Analysis" && (
          <BehavioralView
            sample={sample}
            findings={findings}
            onRan={refresh}
            onEvidenceNav={onEvidenceNav}
          />
        )}
        {ws === "Evidence Explorer" && (
          <EvidenceView
            sample={sample}
            findings={findings}
            onRan={refresh}
            focusFindingId={evFocus?.findingId ?? null}
          />
        )}
        {ws === "Runtime Analysis" && (
          <RuntimeWorkspace
            sample={sample}
            focusRunId={evFocus?.runId ?? null}
            focusEventId={evFocus?.eventId ?? null}
          />
        )}
        {ws === "Report Viewer" && <ReportWorkspace sample={sample} theme={theme} />}
      </main>
      <footer className="statusbar">
        <span className="sb-lamp" title="ready" />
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
  );
}

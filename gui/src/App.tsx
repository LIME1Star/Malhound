import React, { useCallback, useEffect, useRef, useState } from "react";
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
import { Icon, IconName } from "./icons";
import { applyTheme, getTheme, Theme } from "./lib/theme";
import logoMark from "./assets/logo-mark-t.png";

// The eight PRD workspaces, in investigation order. Each is a thin view
// over the orchestrator bridge; analysis logic lives in the C core and
// Python orchestration layers. The icons are the visual pack's workspace
// set, one per workspace, shown on the workspace tabs.
const WORKSPACES: { title: string; icon: IconName }[] = [
  { title: "Investigation Home", icon: "investigation-home" },
  { title: "Binary Explorer", icon: "binary-explorer" },
  { title: "Disassembly", icon: "disassembly" },
  { title: "Control Flow", icon: "control-flow" },
  { title: "Runtime Analysis", icon: "runtime-analysis" },
  { title: "Behavioral Analysis", icon: "behavioural-analysis" },
  { title: "Evidence Explorer", icon: "evidence-explorer" },
  { title: "Report Viewer", icon: "report-viewer" },
];

// A class that is on for a moment after a value changes: it re-applies a CSS
// animation (panel change, theme interpolation) without remounting anything.
function useTransient(dep: unknown, ms: number): boolean {
  const [on, setOn] = useState(false);
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    setOn(false);
    const t = window.setTimeout(() => setOn(true), 0);
    const off = window.setTimeout(() => setOn(false), ms);
    return () => {
      window.clearTimeout(t);
      window.clearTimeout(off);
    };
  }, [dep, ms]);
  return on;
}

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

  // Panel change cross-fades the work area only (140ms); the theme switch
  // interpolates colour for 200ms and nothing else moves.
  const panelChange = useTransient(ws, 160);
  const themeChange = useTransient(theme, 220);

  return (
    <div className={"shell ida" + (themeChange ? " mh-theme-transition" : "")}>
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
          <Icon name="theme" size={14} />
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
      <main className={"workspace" + (panelChange ? " mh-panel-change" : "")}>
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

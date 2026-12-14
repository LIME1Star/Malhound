import React, { useEffect, useMemo, useRef, useState } from "react";
import { layoutCfg, edgePoints, edgeSvgPath } from "../lib/cfglayout";
import { apiLeaves, buildCallGraph, neighbourhood, rollup, FnSemIn, Neighbourhood } from "../lib/callgraph";
import { CAT_COLOR } from "../lib/graphlabel";
import { wrapTitle } from "../lib/graphlabel";
import { EvidenceBadgeSvg } from "../badges";
import { confidenceBadge } from "../lib/evidence";
import { Activity, LottieMotion } from "../motion";

const W = 230, H = 92, LH = 30;

// One line of secondary text, cut to what fits the node box. The main
// explanation is never shrunk or cut; only these trailing notes are.
function clip(text: string, max: number): string {
  return text.length <= max ? text : text.slice(0, max - 1) + "\u2026";
}

// Call-graph level view: the selected function, who calls it, and what it
// calls (bounded). Each node carries the system behaviors the function
// itself shows (observed) and, separately, behaviors only reachable
// through callees (labelled "via", with distance).
// get_call_graph's answer: a bounded selection with its omissions counted.
export interface GraphView {
  focus: string;
  depth: number;
  direction: string;
  nodes: {
    va: string;
    blocks: number;
    summary?: string | null;
    categories: string[];
    apis: Record<string, string[]>;
    confidence?: string | null;
    unresolved_calls?: number;
  }[];
  edges: { from: string; to: string; type: string }[];
  totals: {
    functions_in_artifact: number;
    functions_in_view: number;
    functions_reachable_within_depth: number;
    not_reachable_within_depth: number;
    callees_outside_view: number;
    callers_outside_view: number;
    node_cap: number;
  };
  criteria?: string;
  complete: boolean;
  note: string;
  mode?: string;
  payload_bytes?: number;
}

export function CallGraph({
  cfg, focus, onPick, nameOf, view, depth: depthProp, onDepth,
  nodeCap, onNodeCap, detail, detailFor, detailLoading, onOpenDetail,
  budget, refusal, onFallback,
}: {
  cfg: any; focus: string; onPick: (va: string) => void; nameOf: (va: string) => string;
  // Server-selected view (get_graph_bundle): a bounded neighbourhood with its
  // omissions counted. When present it is what gets drawn - the viewer never
  // holds the whole call graph of a large binary.
  view?: GraphView | null;
  depth?: number;
  onDepth?: (d: number) => void;
  // How many functions to draw. The user picks; the counts follow.
  nodeCap?: number;
  onNodeCap?: (n: number) => void;
  // Instructions are not part of the graph payload. They arrive for one block
  // only when the reader opens it, inside the same budgeted answer.
  detail?: any;
  detailFor?: string | null;
  detailLoading?: boolean;
  onOpenDetail?: (blockStart: string) => void;
  // What the tab is holding right now: summary + selection + open detail.
  budget?: { parts?: Record<string, number>; payload_bytes?: number; view_cap?: number } | null;
  // The server refused the whole answer: say so with its numbers and what the
  // reader can do instead. Never a silently empty graph.
  refusal?: any;
  onFallback?: () => void;
}) {
  // Instructions arrive only through the one budgeted answer the tab holds;
  // the panel draws whatever block that answer carried, and nothing else.
  const openDetail = (blockStart: string) => onOpenDetail?.(blockStart);
  const [localDepth, setLocalDepth] = useState(2);
  const depth = depthProp ?? localDepth;
  const setDepth = (d: number) => { if (onDepth) onDepth(d); else setLocalDepth(d); };
  const sems: Record<string, FnSemIn> | undefined = view
    ? Object.fromEntries(view.nodes.map((n) => [n.va, {
        summary: n.summary ?? "",
        categories: n.categories ?? [],
        confidence: n.confidence ?? "inferred",
        apis: n.apis ?? {},
      }]))
    : cfg?.semantics?.functions;
  const g = useMemo(() => {
    if (!view) {
      // No selection yet, or no artifact: an empty graph, not a crash.
      if (!cfg?.functions) {
        return { callees: new Map<string, string[]>(), callers: new Map<string, string[]>(), unresolved: new Map<string, number>() };
      }
      return buildCallGraph(cfg.functions, cfg.edges ?? []);
    }
    const callees = new Map<string, string[]>();
    const callers = new Map<string, string[]>();
    const unresolved = new Map<string, number>();
    for (const n of view.nodes) {
      callees.set(n.va, []);
      callers.set(n.va, []);
      if (n.unresolved_calls) unresolved.set(n.va, n.unresolved_calls);
    }
    for (const e of view.edges) {
      callees.get(e.from)?.push(e.to);
      callers.get(e.to)?.push(e.from);
    }
    return { callees, callers, unresolved };
  }, [view, cfg]);
  const nb = useMemo<Neighbourhood>(() => {
    if (view && view.mode === "all") {
      // The whole graph is loaded; the canvas shows a window around the
      // selected function, so picking another function moves the window to
      // it. Nothing is unreachable - the list is the index.
      const out: string[] = [focus];
      const seen = new Set(out);
      const adj = new Map<string, string[]>();
      for (const e of view.edges) {
        if (!adj.has(e.from)) adj.set(e.from, []);
        adj.get(e.from)!.push(e.to);
      }
      let frontier = [focus];
      while (out.length < 120 && frontier.length) {
        const next: string[] = [];
        for (const va of frontier) {
          for (const dst of adj.get(va) ?? []) {
            if (seen.has(dst)) continue;
            seen.add(dst);
            out.push(dst);
            next.push(dst);
            if (out.length >= 120) break;
          }
          if (out.length >= 120) break;
        }
        frontier = next;
      }
      const shown = new Set(out);
      const edges = view.edges
        .filter((e) => shown.has(e.from) && shown.has(e.to))
        .slice(0, 400)
        .map((e) => ({ from: e.from, to: e.to }));
      return {
        nodes: out,
        edges,
        hiddenCallees: Math.max(0, view.nodes.length - out.length),
        hiddenCallers: 0,
      };
    }
    return view
      ? {
          nodes: view.nodes.map((n) => n.va),
          edges: view.edges.map((e) => ({ from: e.from, to: e.to })),
          hiddenCallees: view.totals?.callees_outside_view ?? 0,
          hiddenCallers: view.totals?.callers_outside_view ?? 0,
        }
      : neighbourhood(g, focus, depth, 24);
  }, [g, focus, depth, view]);
  const lf = useMemo(
    () => (sems ? apiLeaves(nb.nodes, sems, 2, 4) : { leaves: [], hidden: 0 }),
    [nb, sems]);
  const lay = useMemo(() => {
    const nodes = [...nb.nodes.map((id) => ({ id, h: H })),
      ...lf.leaves.map((l) => ({ id: l.id, h: LH }))];
    const edges = [...nb.edges.filter((e) => e.from !== e.to),
      ...lf.leaves.map((l) => ({ from: l.from, to: l.id, type: "api" }))];
    return { r: layoutCfg(nodes, edges, focus, W, 36, 56), edges };
  }, [nb, focus, lf]);
  const box = useRef<HTMLDivElement>(null);
  const svgBox = useRef<HTMLDivElement>(null);
  // Fit the initial view: the whole selection is scaled to the pane so no
  // node starts clipped. Nothing is hidden by the fit; it only shrinks.
  const [avail, setAvail] = useState(0);
  useEffect(() => {
    const el = svgBox.current;
    if (!el) return;
    const measure = () => setAvail(el.clientWidth);
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  // Readable floor: never shrink text below 0.85 to make a big selection fit.
  // Past that the graph pans instead, and the zoom buttons go in and out.
  const [zoom, setZoom] = useState(1);
  const fit = useMemo(() => {
    const w = lay.r.width + 40;
    const h = lay.r.height + 40;
    const base = avail > 0 ? Math.min(1, (avail - 6) / w) : 1;
    const s = Math.max(0.85, base) * zoom;
    return { s, w: Math.max(1, w * s), h: Math.max(1, h * s) };
  }, [lay, avail, zoom]);
  useEffect(() => {
    const p = lay.r.pos.get(focus);
    const el = box.current?.parentElement;
    if (p && el) {
      // Only the graph's own scroller moves horizontally: centering the
      // focus node on the outer pane would scroll the header text, the
      // entry-path list and the legend out of view.
      el.scrollTop = 0;
    }
    const sx = svgBox.current;
    if (p && sx) sx.scrollLeft = 0;
  }, [lay, focus]);
  const num = (n?: number) => (n == null ? "?" : n.toLocaleString("en-US"));
  if (refusal && refusal.available === false) {
    const parts = refusal.parts ?? {};
    return (
      <div className="cgover" style={{ padding: "10px 14px" }}>
        <div className="note">
          <b>Not drawn: this view would exceed the viewer budget.</b>
        </div>
        {refusal.parts && (
          <div className="note mono" style={{ marginTop: 6 }} data-budget="refused">
            summary {num(parts.summary)} + selection {num(parts.selection)} +
            detail {num(parts.detail)} = {num(refusal.payload_bytes)} bytes, over
            the {num(refusal.view_cap)}-byte budget
          </div>
        )}
        <div className="note" style={{ marginTop: 6 }}>{refusal.note}</div>
        {refusal.fallback && (
          <div className="note">Instead: {refusal.fallback}.</div>
        )}
        {onFallback && (
          <button className="tb-btn" style={{ marginTop: 6 }} onClick={onFallback}>
            Use 100 functions
          </button>
        )}
      </div>
    );
  }
  if (!sems)
    return <div className="empty">No behavior labels for this sample (re-run recursive disasm).</div>;
  const { r } = lay;
  const own = (va: string) => sems[va]?.categories ?? [];
  return (
    <div className="cgview" ref={box}>
      <div className="graphbar" style={{ position: "sticky", top: 0, zIndex: 1 }}>
        <span className="note">
          {view && (
            <>
              <b>Selected view.</b> {view.note}. {view.criteria}.{" "}
            </>
          )}
          Call graph around {nameOf(focus)}: {nb.nodes.length} functions
          {nb.hiddenCallees + nb.hiddenCallers > 0 &&
            `; ${nb.hiddenCallees} callees and ${nb.hiddenCallers} callers not shown (cap)`}
          {lf.hidden > 0 && `; ${lf.hidden} API names hidden (cap)`}
          {budget?.parts && (
            <span data-budget="held">
              {" "}Held: summary {num(budget.parts.summary)} + selection{" "}
              {num(budget.parts.selection)} + detail {num(budget.parts.detail)} ={" "}
              <b>{num(budget.payload_bytes)}</b> bytes of the {num(budget.view_cap)}{" "}
              budget.
            </span>
          )}
        </span>
        <span className="graphctl">
          {onNodeCap && (
            <label className="note" style={{ display: "inline-flex", gap: 4, alignItems: "center" }}>
              functions
              <select
                value={nodeCap ?? 12}
                onChange={(e) => onNodeCap(Number(e.target.value))}
                title="How many functions this view draws. Fewer is more readable; more shows wider context. The omission counts follow the choice."
              >
                {[4, 6, 12, 24, 48, 100].map((n) => (
                  <option key={n} value={n}>{n}</option>
                ))}
                <option value={0}>Entire graph</option>
              </select>
              <span className="capwarn" title="Larger selections take longer to build and to draw.">
                More functions can take much longer to load.
              </span>
            </label>
          )}
          {[1, 2, 3].map((d) => (
            <button key={d} className={"tb-btn" + (depth === d ? " sel" : "")}
              onClick={() => setDepth(d)}>{d} deep</button>
          ))}
          <button className="tb-btn" title="Zoom out" onClick={() => setZoom((z) => Math.max(0.5, +(z - 0.15).toFixed(2)))}>−</button>
          <span className="note mono">{Math.round(fit.s * 100)}%</span>
          <button className="tb-btn" title="Zoom in" onClick={() => setZoom((z) => Math.min(2.5, +(z + 0.15).toFixed(2)))}>+</button>
          <button className="tb-btn" title="Fit the whole selection to the pane" onClick={() => setZoom(1)}>Fit</button>
          {onOpenDetail && (
            <button
              className={"tb-btn" + (detailFor === focus ? " sel" : "")}
              title="Fetch this block's instructions (not part of the graph payload)"
              onClick={() => openDetail(focus)}
            >
              {detailLoading ? "Fetching…" : "Instructions"}
            </button>
          )}
          {detailLoading && (
            <Activity name="casting" label="Probing for instructions" width={96} height={32} />
          )}
        </span>
      </div>
      {cfg?.semantics?.paths?.paths?.length > 0 && (
        <details className="note" style={{ padding: "4px 8px" }}>
          <summary>
            How does the entry point reach notable API calls?{" "}
            ({cfg.semantics.paths.total} found through direct calls
            {cfg.semantics.paths.unreachable > 0 &&
              `; ${cfg.semantics.paths.unreachable} more calls sit in functions the entry does not reach this way`})
          </summary>
          <div className="note">{cfg.semantics.paths.note}</div>
          <ul style={{ margin: "4px 0", paddingLeft: 16, maxHeight: 220, overflow: "auto" }}>
            {cfg.semantics.paths.paths.map((p: any, i: number) => (
              <li key={i}>
                <b>{p.api}</b> ({p.category}, {p.hops} hop{p.hops === 1 ? "" : "s"}):{" "}
                {p.path.map((va: string, k: number) => (
                  <span key={va}>
                    {k > 0 && " \u2192 "}
                    <a href="#" onClick={(e) => { e.preventDefault(); onPick(va); }}>{nameOf(va)}</a>
                  </span>
                ))}
              </li>
            ))}
          </ul>
        </details>
      )}
      <div className="note" style={{ padding: "6px 14px" }}>
        Arrows are direct calls found statically. Calls through registers are
        not drawn; the count is shown on the function. Dashed boxes are Windows
        APIs the function itself calls. Dots are the same behaviors; "via" lines come from a function it calls.
      </div>
      <div ref={svgBox} style={{ overflowX: "auto", overflowY: "hidden" }}>
      <svg width={fit.w} height={fit.h} className="cgsvg">
        <defs>
          <marker id="cg-arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#c28d43" />
          </marker>
        </defs>
        <g transform={`scale(${fit.s}) translate(20,20)`}>
          {lay.edges.map((e, i) => {
            const a = r.pos.get(e.from), b = r.pos.get(e.to);
            if (!a || !b) return null;
            const leaf = e.to.startsWith("api:");
            const hh = (id: string) => (id.startsWith("api:") ? LH : H);
            const back = r.back.has(e.from + ">" + e.to);
            const d = back
              ? `M ${a.x + W} ${a.y + H / 2} C ${r.width + 24} ${a.y + H / 2}, ${r.width + 24} ${b.y + H / 2}, ${b.x + W} ${b.y + H / 2}`
              : edgeSvgPath(edgePoints({ x: a.x + W / 2, y: a.y + hh(e.from) }, { x: b.x + W / 2, y: b.y },
                  r.routes.get(e.from + ">" + e.to) ?? []));
            return <path key={i} d={d} fill="none" stroke={leaf ? "#7a8fa6" : "#c28d43"}
              strokeWidth={leaf ? 1 : 1.4} strokeDasharray={leaf ? "4 3" : undefined}
              opacity={0.85} markerEnd="url(#cg-arr)" />;
          })}
          {lf.leaves.map((l) => {
            const p = r.pos.get(l.id);
            if (!p) return null;
            return (
              <g key={l.id} transform={`translate(${p.x},${p.y})`}>
                <rect width={W} height={LH} rx={2} fill="none" stroke={CAT_COLOR[l.cat] ?? "#7a8fa6"}
                  strokeDasharray="4 3" />
                <text x={9} y={19} className="gmore mono">API {l.api} ({l.cat})</text>
              </g>
            );
          })}
          {nb.nodes.map((va) => {
            const p = r.pos.get(va);
            if (!p) return null;
            const sm = sems[va];
            const via = rollup(g, sems, va).slice(0, 2);
            const un = g.unresolved.get(va) ?? 0;
            const lines = wrapTitle(sm?.summary ?? "", 30, 2);
            return (
              <g key={va} transform={`translate(${p.x},${p.y})`}
                className={"gnode" + (va === focus ? " entry sel" : "") + (detailFor === va ? " det" : "")}
                onClick={() => onPick(va)}>
                <rect width={W} height={H} rx={2} className="grect" />
                <text x={9} y={15} className="ghead mono">{nameOf(va)}</text>
                {sm && (
                  <>
                    <text x={W - 28} y={15} textAnchor="end" className={"gconf " + sm.confidence}>{sm.confidence}</text>
                    <EvidenceBadgeSvg state={confidenceBadge(sm.confidence)} x={W - 23} y={3} />
                  </>
                )}
                {own(va).map((c, j) => (
                  <circle key={c} cx={14 + j * 14} cy={28} r={5} fill={CAT_COLOR[c] ?? "#7a8fa6"}>
                    <title>{c}</title>
                  </circle>
                ))}
                {lines.map((ln, j) => (
                  <text key={j} x={9} y={46 + j * 13} className="gtitle">{ln}</text>
                ))}
                {via.map((v, j) => (
                  <text key={"v" + j} x={9} y={72 + j * 11} className="gmore mono">
                    {clip(`via ${nameOf(v.from)}: ${v.cat} (${v.api}), ${v.depth} call${v.depth > 1 ? "s" : ""} away`, 34)}
                  </text>
                ))}
                {un > 0 && (
                  <text x={W - 7} y={H - 5} textAnchor="end" className="gmore mono">+{un} unresolved calls</text>
                )}
              </g>
            );
          })}
        </g>
      </svg>
      </div>
      {detailFor && (
        <div className="blockdetail" data-detail-for={detail?.block?.start ?? ""}
          style={{ padding: "6px 14px", maxHeight: 260, overflow: "auto" }}>
          <div className="note" style={{ display: "flex", alignItems: "center", gap: 8 }}>
            {detail && (
              <LottieMotion
                name={detail.available === false ? "trail-lost" : "trail-found"}
                label={detail.available === false ? "trail lost: no instructions" : "trail found: instructions resolved"}
                width={72}
                height={24}
                loop={false}
                replayKey={detailFor}
              />
            )}
            <span>
            Instructions for {nameOf(detailFor)}
            {detail?.block?.instruction_count != null &&
              ` — ${detail.block.instruction_count} instruction(s)`}
            {detail?.payload_bytes != null &&
              `, ${detail.payload_bytes.toLocaleString()} bytes fetched on demand`}
            {detail?.available === false && ` — ${detail.note}`}
            </span>
          </div>
          <pre className="mono" style={{ margin: 0, fontSize: 11.5 }}>
            {(detail?.block?.instructions ?? []).map((i: any) => (
              <div key={i.va}>
                {i.va}  {String(i.bytes ?? "").padEnd(20)}  {i.mnemonic} {i.operands}
              </div>
            ))}
          </pre>
        </div>
      )}
    </div>
  );
}

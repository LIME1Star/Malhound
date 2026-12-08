import React, { useEffect, useMemo, useRef, useState } from "react";
import { layoutCfg, edgePoints, edgeSvgPath } from "../lib/cfglayout";
import { apiLeaves, buildCallGraph, neighbourhood, rollup, FnSemIn } from "../lib/callgraph";
import { CAT_COLOR } from "../lib/graphlabel";
import { wrapTitle } from "../lib/graphlabel";

const W = 230, H = 92, LH = 30;

// Call-graph level view: the selected function, who calls it, and what it
// calls (bounded). Each node carries the system behaviors the function
// itself shows (observed) and, separately, behaviors only reachable
// through callees (labelled "via", with distance).
export function CallGraph({
  cfg, focus, onPick, nameOf,
}: {
  cfg: any; focus: string; onPick: (va: string) => void; nameOf: (va: string) => string;
}) {
  const [depth, setDepth] = useState(2);
  const sems: Record<string, FnSemIn> | undefined = cfg?.semantics?.functions;
  const g = useMemo(() => buildCallGraph(cfg.functions, cfg.edges), [cfg]);
  const nb = useMemo(() => neighbourhood(g, focus, depth, 24), [g, focus, depth]);
  const lf = useMemo(
    () => (sems ? apiLeaves(nb.nodes, sems, 3, 12) : { leaves: [], hidden: 0 }),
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
    if (p && sx) {
      sx.scrollLeft = Math.max(0, p.x + 20 + W / 2 - sx.clientWidth / 2);
    }
  }, [lay, focus]);
  if (!sems)
    return <div className="empty">No behavior labels for this sample (re-run recursive disasm).</div>;
  const { r } = lay;
  const own = (va: string) => sems[va]?.categories ?? [];
  return (
    <div className="cgview" ref={box}>
      <div className="graphbar" style={{ position: "sticky", top: 0, zIndex: 1 }}>
        <span className="note">
          Call graph around {nameOf(focus)}: {nb.nodes.length} functions
          {nb.hiddenCallees + nb.hiddenCallers > 0 &&
            `; ${nb.hiddenCallees} callees and ${nb.hiddenCallers} callers not shown (cap)`}
          {lf.hidden > 0 && `; ${lf.hidden} API names hidden (cap)`}
        </span>
        <span className="graphctl">
          {[1, 2, 3].map((d) => (
            <button key={d} className={"tb-btn" + (depth === d ? " sel" : "")}
              onClick={() => setDepth(d)}>{d} deep</button>
          ))}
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
      <svg width={r.width + 40} height={r.height + 40} className="cgsvg">
        <defs>
          <marker id="cg-arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#c28d43" />
          </marker>
        </defs>
        <g transform="translate(20,20)">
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
            const lines = wrapTitle(sm?.summary ?? "", 36, 2);
            return (
              <g key={va} transform={`translate(${p.x},${p.y})`}
                className={"gnode" + (va === focus ? " entry sel" : "")}
                onClick={() => onPick(va)}>
                <rect width={W} height={H} rx={2} className="grect" />
                <text x={9} y={15} className="ghead mono">{nameOf(va)}</text>
                {sm && (
                  <text x={W - 7} y={15} textAnchor="end" className={"gconf " + sm.confidence}>{sm.confidence}</text>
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
                    via {nameOf(v.from)}: {v.cat} ({v.api}), {v.depth} call{v.depth > 1 ? "s" : ""} away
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
    </div>
  );
}

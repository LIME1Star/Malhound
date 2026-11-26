import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/bridge";
import { Sample } from "../lib/types";
import { AnalysisActions } from "../ui";

// Disassembly workspace: a serious reverse-engineering environment.
// Left dock: function navigation. Center: the instruction listing with a
// selected-instruction detail strip. Right: the control-flow graph with
// real zoom controls. Splitters between the docks are draggable; graph
// and listing stay in sync in both directions. All data comes from the
// orchestrator's get_cfg artifact; cross-references shown here are the
// artifact's own call edges grouped by function - presentation, not new
// analysis.

interface Ins {
  va: string;
  bytes: string;
  mnemonic: string;
  operands: string;
}
interface Block {
  start: string;
  end: string;
  instruction_count: number;
  instructions: Ins[];
}
interface Edge {
  from: string;
  to: string;
  type: string;
}
interface Fn {
  va: string;
  kind: string;
  candidate: boolean;
  blocks: string[];
  note?: string;
}
interface Cfg {
  available: boolean;
  note?: string;
  blocks: Block[];
  edges: Edge[];
  functions: Fn[];
  jump_tables: any[];
  coverage: any;
}

const NODE_W = 216;
const LINE_H = 14;
const HEAD_H = 22;
const MAX_LINES = 7;

function nodeHeight(b: Block): number {
  return HEAD_H + Math.min(b.instructions.length, MAX_LINES) * LINE_H + 8;
}

// Layered layout: longest-path layering from the entry block, back edges
// ignored for layering but drawn. Deterministic; no physics.
function layout(fn: Fn, blockMap: Map<string, Block>, edges: Edge[]) {
  const starts = new Set(fn.blocks);
  const out = new Map<string, Edge[]>();
  for (const e of edges) {
    if (starts.has(e.from) && starts.has(e.to)) {
      if (!out.has(e.from)) out.set(e.from, []);
      out.get(e.from)!.push(e);
    }
  }
  const layer = new Map<string, number>();
  const order: string[] = [];
  const visit = (va: string, l: number, stack: Set<string>) => {
    if (stack.has(va)) return; // back edge
    if ((layer.get(va) ?? -1) < l) layer.set(va, l);
    if (!order.includes(va)) order.push(va);
    stack.add(va);
    for (const e of out.get(va) ?? []) visit(e.to, l + 1, stack);
    stack.delete(va);
  };
  visit(fn.va, 0, new Set());
  for (const s of fn.blocks) if (!layer.has(s)) visit(s, 0, new Set());

  const byLayer = new Map<number, string[]>();
  for (const [va, l] of layer) {
    if (!byLayer.has(l)) byLayer.set(l, []);
    byLayer.get(l)!.push(va);
  }
  for (const arr of byLayer.values())
    arr.sort((a, b) => order.indexOf(a) - order.indexOf(b));

  const pos = new Map<string, { x: number; y: number; h: number }>();
  const GAP_X = 40;
  const GAP_Y = 64;
  const layers = [...byLayer.keys()].sort((a, b) => a - b);
  let y = 0;
  let maxW = 100;
  for (const l of layers) {
    const row = byLayer.get(l)!;
    let x = 0;
    let rowH = 0;
    for (const va of row) {
      const b = blockMap.get(va)!;
      const h = nodeHeight(b);
      pos.set(va, { x, y, h });
      x += NODE_W + GAP_X;
      rowH = Math.max(rowH, h);
    }
    maxW = Math.max(maxW, x - GAP_X);
    y += rowH + GAP_Y;
  }
  return { pos, out, width: maxW, height: y - GAP_Y };
}

function edgeColor(t: string): string {
  switch (t) {
    case "cond_true":
      return "#46b164";
    case "cond_false":
      return "#e06c60";
    case "call":
      return "#d3a040";
    default:
      return "#8d9cae";
  }
}

function blockKind(fn: Fn, b: Block, out: Edge[] | undefined): string {
  if (b.start.toLowerCase() === fn.va.toLowerCase()) return "entry";
  const last = b.instructions[b.instructions.length - 1];
  if (last && last.mnemonic.startsWith("ret")) return "ret";
  if ((out ?? []).some((e) => e.type.startsWith("cond"))) return "cond";
  return "normal";
}

// Draggable splitter between docks.
function Splitter({ onDrag }: { onDrag: (dx: number) => void }) {
  const last = useRef<number | null>(null);
  const move = useCallback(
    (e: MouseEvent) => {
      if (last.current === null) return;
      onDrag(e.clientX - last.current);
      last.current = e.clientX;
    },
    [onDrag]
  );
  const up = useCallback(() => {
    last.current = null;
    window.removeEventListener("mousemove", move);
    window.removeEventListener("mouseup", up);
    document.body.style.cursor = "";
  }, [move]);
  return (
    <div
      className="splitter"
      onMouseDown={(e) => {
        last.current = e.clientX;
        document.body.style.cursor = "col-resize";
        window.addEventListener("mousemove", move);
        window.addEventListener("mouseup", up);
      }}
    />
  );
}

export function CodeWorkspace({
  sample,
  onRan,
}: {
  sample: Sample | null;
  onRan?: () => void;
}) {
  const [cfg, setCfg] = useState<Cfg | null>(null);
  const [err, setErr] = useState("");
  const [filter, setFilter] = useState("");
  const [fnSel, setFnSel] = useState<string>("");
  const [blkSel, setBlkSel] = useState<string>("");
  const [insSel, setInsSel] = useState<Ins | null>(null);
  const [view, setView] = useState({ x: 20, y: 20, k: 1 });
  const [leftW, setLeftW] = useState(272);
  const [rightW, setRightW] = useState(560);
  const drag = useRef<{ x: number; y: number } | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const graphRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!sample) return;
    setErr("");
    api
      .getCfg(sample.id)
      .then((c: Cfg) => {
        if (!c.available) {
          setCfg(null);
          setErr(c.note ?? "CFG not available");
          return;
        }
        setCfg(c);
        const legible = [...c.functions]
          .filter((f) => f.blocks.length >= 4 && f.blocks.length <= 24)
          .sort((a, b) => b.blocks.length - a.blocks.length)[0];
        const best =
          c.functions[0] ??
          legible ??
          [...c.functions].sort(
            (a, b) => b.blocks.length - a.blocks.length
          )[0];
        setFnSel((cur) => cur || best?.va || "");
      })
      .catch((e) => setErr(String(e)));
  }, [sample?.id]);

  const blockMap = useMemo(
    () => new Map((cfg?.blocks ?? []).map((b) => [b.start, b])),
    [cfg]
  );
  const fn = cfg?.functions.find(
    (f) => f.va.toLowerCase() === fnSel.toLowerCase()
  );
  const lay = useMemo(
    () => (fn ? layout(fn, blockMap, cfg!.edges) : null),
    [fn, blockMap, cfg]
  );

  // Cross-references: call edges that cross the selected function's
  // boundary, grouped as callees (out of this function) and callers
  // (into it). Pure presentation of artifact edges.
  const xrefs = useMemo(() => {
    if (!cfg || !fn) return { callees: [] as string[], callers: [] as string[] };
    const mine = new Set(fn.blocks);
    const owner = new Map<string, string>();
    for (const f of cfg.functions)
      for (const b of f.blocks) owner.set(b, f.va);
    const callees = new Set<string>();
    const callers = new Set<string>();
    for (const e of cfg.edges) {
      if (e.type !== "call") continue;
      const fromFn = owner.get(e.from);
      const toFn = owner.get(e.to);
      if (mine.has(e.from) && toFn && toFn !== fn.va) callees.add(toFn);
      if (mine.has(e.to) && fromFn && fromFn !== fn.va) callers.add(fromFn);
    }
    return {
      callees: [...callees].sort(),
      callers: [...callers].sort(),
    };
  }, [cfg, fn]);

  const fnInsCount = useMemo(
    () =>
      fn
        ? fn.blocks.reduce(
            (n, s) => n + (blockMap.get(s)?.instruction_count ?? 0),
            0
          )
        : 0,
    [fn, blockMap]
  );

  const fns = useMemo(() => {
    const all = cfg?.functions ?? [];
    const f = filter.trim().toLowerCase();
    const list = f
      ? all.filter((x) => x.va.toLowerCase().includes(f) || x.kind.includes(f))
      : all;
    return [...list].sort((a, b) => parseInt(a.va, 16) - parseInt(b.va, 16));
  }, [cfg, filter]);

  const fitGraph = useCallback(() => {
    if (!lay || !graphRef.current) return;
    const el = graphRef.current;
    const w = el.clientWidth - 48;
    const h = el.clientHeight - 48;
    if (w <= 0 || h <= 0) return;
    const k = Math.min(1, w / lay.width, h / lay.height);
    setView({ x: 24 + Math.max(0, (w - lay.width * k) / 2), y: 24, k });
  }, [lay]);

  useEffect(fitGraph, [fnSel, lay?.width, lay?.height]);

  const zoom = (factor: number) =>
    setView((v) => ({ ...v, k: Math.min(4, Math.max(0.12, v.k * factor)) }));

  const scrollToBlock = (va: string) => {
    setBlkSel(va);
    const el = listRef.current?.querySelector(
      `[data-blk="${va}"]`
    ) as HTMLElement | null;
    el?.scrollIntoView({ block: "center", behavior: "smooth" });
  };

  if (!sample)
    return <div className="empty">Pick a sample to open the disassembly.</div>;
  if (err)
    return (
      <div className="empty">
        {err}.
        <span className="empty-hint">
          Run "Recursive disasm" from the workspace toolbar first.
        </span>
      </div>
    );
  if (!cfg) return <div className="empty">Loading CFG…</div>;

  const cov = cfg.coverage ?? {};

  return (
    <div className="codews-wrap">
      <AnalysisActions sample={sample} only={["cfg"]} onRan={onRan} />
      <div className="codews">
        {/* function navigation dock */}
        <div className="code-left" style={{ width: leftW }}>
          <div className="pane-title">Functions ({cfg.functions.length})</div>
          <input
            className="fnfilter"
            placeholder="filter by address or kind…"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          <div className="fnlist">
            {fns.slice(0, 3000).map((f) => (
              <div
                key={f.va}
                className={"fnrow" + (f.va === fnSel ? " sel" : "")}
                onClick={() => {
                  setFnSel(f.va);
                  setBlkSel("");
                  setInsSel(null);
                }}
                title={f.note}
              >
                <span className="mono">{f.va}</span>
                <span className="fnkind">{f.kind}</span>
                {f.candidate && <span className="cand">cand</span>}
              </div>
            ))}
          </div>
          <div className="covbox">
            coverage {Math.round((cov.reached_fraction ?? 0) * 1000) / 10}% (
            {cov.reached_bytes}/{cov.executable_bytes} bytes)
            <div className="covbar">
              <div
                style={{ width: `${(cov.reached_fraction ?? 0) * 100}%` }}
              />
            </div>
            <div className="note" style={{ marginTop: 6 }}>
              {cov.note}
            </div>
          </div>
        </div>

        <Splitter onDrag={(dx) => setLeftW((w) => Math.min(480, Math.max(180, w + dx)))} />

        {/* instruction listing */}
        <div className="code-mid">
          <div className="fninfo">
            <span className="mono fninfo-va">{fn?.va ?? "—"}</span>
            <span className="chip">{fn?.kind}</span>
            {fn?.candidate && <span className="chip warn">candidate</span>}
            <span className="note">
              {fn?.blocks.length ?? 0} blocks · {fnInsCount} instructions
            </span>
            {(xrefs.callers.length > 0 || xrefs.callees.length > 0) && (
              <span className="fninfo-xrefs">
                {xrefs.callers.length > 0 && (
                  <span className="note">
                    called by{" "}
                    {xrefs.callers.slice(0, 4).map((c) => (
                      <button
                        key={c}
                        className="xref mono"
                        onClick={() => setFnSel(c)}
                      >
                        {c}
                      </button>
                    ))}
                    {xrefs.callers.length > 4 &&
                      ` +${xrefs.callers.length - 4}`}
                  </span>
                )}
                {xrefs.callees.length > 0 && (
                  <span className="note">
                    calls{" "}
                    {xrefs.callees.slice(0, 4).map((c) => (
                      <button
                        key={c}
                        className="xref mono"
                        onClick={() => setFnSel(c)}
                      >
                        {c}
                      </button>
                    ))}
                    {xrefs.callees.length > 4 &&
                      ` +${xrefs.callees.length - 4}`}
                  </span>
                )}
              </span>
            )}
          </div>
          <div className="inslist" ref={listRef}>
            {fn &&
              fn.blocks
                .slice()
                .sort((a, b) => parseInt(a, 16) - parseInt(b, 16))
                .map((start) => {
                  const b = blockMap.get(start);
                  if (!b) return null;
                  return (
                    <div
                      key={start}
                      data-blk={start}
                      className={"blk" + (blkSel === start ? " sel" : "")}
                      onClick={() => setBlkSel(start)}
                    >
                      <div className="blkhead mono">{start}</div>
                      {b.instructions.map((i) => (
                        <div
                          key={i.va}
                          className={
                            "insrow" + (insSel?.va === i.va ? " insel" : "")
                          }
                          onClick={(e) => {
                            e.stopPropagation();
                            setInsSel(i);
                            setBlkSel(start);
                          }}
                        >
                          <span className="insva mono">
                            {i.va.replace("0x", "")}
                          </span>
                          <span className="insbytes mono">{i.bytes}</span>
                          <span className="insmn mono">{i.mnemonic}</span>
                          <span className="insop mono">{i.operands}</span>
                        </div>
                      ))}
                    </div>
                  );
                })}
          </div>
          {insSel && (
            <div className="insdetail">
              <span className="mono insd-va">{insSel.va}</span>
              <span className="mono insd-bytes">{insSel.bytes}</span>
              <span className="mono insd-text">
                {insSel.mnemonic} {insSel.operands}
              </span>
              <span className="note">block {blkSel}</span>
            </div>
          )}
        </div>

        <Splitter
          onDrag={(dx) => setRightW((w) => Math.min(1100, Math.max(320, w - dx)))}
        />

        {/* control-flow graph */}
        <div className="code-right" style={{ width: rightW }} ref={graphRef}>
          <div className="graphbar">
            <span className="pane-title" style={{ border: 0, padding: 0 }}>
              Control-flow graph — {fn ? `${fn.blocks.length} blocks` : ""}
            </span>
            <div className="graphctl">
              <button className="tb-btn" onClick={() => zoom(0.8)} title="Zoom out">
                −
              </button>
              <span className="note" style={{ minWidth: 44, textAlign: "center" }}>
                {Math.round(view.k * 100)}%
              </span>
              <button className="tb-btn" onClick={() => zoom(1.25)} title="Zoom in">
                +
              </button>
              <button className="tb-btn" onClick={fitGraph} title="Fit to pane">
                Fit
              </button>
            </div>
          </div>
          {fn && lay && (
            <svg
              className="cfg"
              onWheel={(e) => zoom(e.deltaY < 0 ? 1.12 : 0.89)}
              onMouseDown={(e) =>
                (drag.current = { x: e.clientX, y: e.clientY })
              }
              onMouseMove={(e) => {
                if (!drag.current) return;
                setView((v) => ({
                  ...v,
                  x: v.x + (e.clientX - drag.current!.x),
                  y: v.y + (e.clientY - drag.current!.y),
                }));
                drag.current = { x: e.clientX, y: e.clientY };
              }}
              onMouseUp={() => (drag.current = null)}
              onMouseLeave={() => (drag.current = null)}
            >
              <defs>
                {[
                  ["t", "#46b164"],
                  ["f", "#e06c60"],
                  ["j", "#8d9cae"],
                  ["c", "#d3a040"],
                ].map(([id, col]) => (
                  <marker
                    key={id}
                    id={"arr-" + id}
                    viewBox="0 0 10 10"
                    refX="9"
                    refY="5"
                    markerWidth="7"
                    markerHeight="7"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0 0 L 10 5 L 0 10 z" fill={col} />
                  </marker>
                ))}
              </defs>
              <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
                {[...lay.out.entries()].flatMap(([from, es]) =>
                  es.map((e, i) => {
                    const a = lay.pos.get(e.from);
                    const bpos = lay.pos.get(e.to);
                    if (!a || !bpos) return null;
                    const back = bpos.y <= a.y;
                    const x1 = a.x + NODE_W / 2;
                    const y1 = back ? a.y + a.h / 2 : a.y + a.h;
                    const x2 = bpos.x + NODE_W / 2;
                    const y2 = back ? bpos.y + bpos.h / 2 : bpos.y;
                    const col = edgeColor(e.type);
                    const mk =
                      e.type === "cond_true"
                        ? "arr-t"
                        : e.type === "cond_false"
                        ? "arr-f"
                        : e.type === "call"
                        ? "arr-c"
                        : "arr-j";
                    const mx = (x1 + x2) / 2;
                    return (
                      <path
                        key={from + e.to + i}
                        d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                        fill="none"
                        stroke={col}
                        strokeWidth={1.5}
                        opacity={0.85}
                        markerEnd={`url(#${mk})`}
                      />
                    );
                  })
                )}
                {fn.blocks.map((start) => {
                  const b = blockMap.get(start);
                  const p = lay.pos.get(start);
                  if (!b || !p) return null;
                  const kind = blockKind(fn, b, lay.out.get(start));
                  return (
                    <g
                      key={start}
                      transform={`translate(${p.x},${p.y})`}
                      onClick={() => scrollToBlock(start)}
                      className={
                        "gnode " + kind + (blkSel === start ? " sel" : "")
                      }
                    >
                      <rect
                        width={NODE_W}
                        height={p.h}
                        rx={5}
                        className="grect"
                      />
                      <text x={9} y={15} className="ghead mono">
                        {start} · {b.instruction_count} ins
                      </text>
                      {b.instructions.slice(0, MAX_LINES).map((ins, j) => (
                        <text
                          key={ins.va}
                          x={9}
                          y={HEAD_H + 11 + j * LINE_H}
                          className="gins mono"
                        >
                          {ins.mnemonic}{" "}
                          {ins.operands.length > 26
                            ? ins.operands.slice(0, 26) + "…"
                            : ins.operands}
                        </text>
                      ))}
                      {b.instructions.length > MAX_LINES && (
                        <text
                          x={9}
                          y={HEAD_H + 11 + MAX_LINES * LINE_H}
                          className="gmore mono"
                        >
                          … {b.instructions.length - MAX_LINES} more
                        </text>
                      )}
                    </g>
                  );
                })}
              </g>
            </svg>
          )}
        </div>
      </div>
    </div>
  );
}

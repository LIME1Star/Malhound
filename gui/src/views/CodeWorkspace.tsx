import React, { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/bridge";
import { Sample } from "../lib/types";

// Disassembly workspace: IDA-style tri-pane. Left: function list. Center:
// instruction listing. Right (the centerpiece): the selected function's
// control-flow graph, laid out and rendered as SVG. All data comes from the
// orchestrator's get_cfg artifact; nothing is computed from guesses.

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

const NODE_W = 210;
const LINE_H = 13;
const HEAD_H = 20;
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

  // Top-down (IDA-style): each layer is a row; blocks flow downward.
  const pos = new Map<string, { x: number; y: number; h: number }>();
  const GAP_X = 34;
  const GAP_Y = 56;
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
  const maxH = y - GAP_Y;
  return { pos, out, width: maxW, height: maxH };
}

function edgeColor(t: string): string {
  switch (t) {
    case "cond_true":
      return "#3fb950";
    case "cond_false":
      return "#f47067";
    case "call":
      return "#d29922";
    default:
      return "#8b9bc0";
  }
}

function blockKind(fn: Fn, b: Block, out: Edge[] | undefined): string {
  if (b.start.toLowerCase() === fn.va.toLowerCase()) return "entry";
  const last = b.instructions[b.instructions.length - 1];
  if (last && last.mnemonic.startsWith("ret")) return "ret";
  if ((out ?? []).some((e) => e.type.startsWith("cond"))) return "cond";
  return "normal";
}

export function CodeWorkspace({ sample }: { sample: Sample | null }) {
  const [cfg, setCfg] = useState<Cfg | null>(null);
  const [err, setErr] = useState("");
  const [filter, setFilter] = useState("");
  const [fnSel, setFnSel] = useState<string>("");
  const [blkSel, setBlkSel] = useState<string>("");
  const [view, setView] = useState({ x: 20, y: 20, k: 1 });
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
        // default: the entry function (roots come first in the artifact);
        // fall back to a legible mid-size function, then the largest
        const legible = [...c.functions]
          .filter((f) => f.blocks.length >= 4 && f.blocks.length <= 24)
          .sort((a, b) => b.blocks.length - a.blocks.length)[0];
        const best = c.functions[0] ?? legible ??
          [...c.functions].sort((a, b) => b.blocks.length - a.blocks.length)[0];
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

  const fns = useMemo(() => {
    const all = cfg?.functions ?? [];
    const f = filter.trim().toLowerCase();
    const list = f
      ? all.filter((x) => x.va.toLowerCase().includes(f) || x.kind.includes(f))
      : all;
    return [...list].sort(
      (a, b) => parseInt(a.va, 16) - parseInt(b.va, 16)
    );
  }, [cfg, filter]);

  // Fit the whole graph into the pane whenever the selection changes.
  useEffect(() => {
    if (!lay || !graphRef.current) return;
    const el = graphRef.current;
    const w = el.clientWidth - 48;
    const h = el.clientHeight - 48;
    if (w <= 0 || h <= 0) return;
    const k = Math.min(1, w / lay.width, h / lay.height);
    setView({
      x: 24 + Math.max(0, (w - lay.width * k) / 2),
      y: 24,
      k,
    });
  }, [fnSel, lay?.width, lay?.height]);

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
        {err}. Run "recursive disasm" from the sample bar first.
      </div>
    );
  if (!cfg) return <div className="empty">Loading CFG…</div>;

  const cov = cfg.coverage ?? {};

  return (
    <div className="codews">
      {/* left: functions */}
      <div className="code-left">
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
              className={
                "fnrow" + (f.va === fnSel ? " sel" : "")
              }
              onClick={() => {
                setFnSel(f.va);
                setBlkSel("");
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
            <div style={{ width: `${(cov.reached_fraction ?? 0) * 100}%` }} />
          </div>
        </div>
      </div>

      {/* center: instructions */}
      <div className="code-mid" ref={listRef}>
        <div className="pane-title">
          Disassembly — {fn ? fn.va : "—"}{" "}
          {fn?.candidate ? "(candidate)" : ""}
        </div>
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
                  className={
                    "blk" + (blkSel === start ? " sel" : "")
                  }
                  onClick={() => setBlkSel(start)}
                >
                  <div className="blkhead mono">{start}</div>
                  {b.instructions.map((i) => (
                    <div key={i.va} className="insrow">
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

      {/* right: the graph */}
      <div className="code-right" ref={graphRef}>
        <div className="pane-title">
          Control-flow graph — {fn ? `${fn.blocks.length} blocks` : ""}
          <span className="graphhint">
            drag to pan · wheel to zoom · click a block
          </span>
        </div>
        {fn && lay && (
          <svg
            className="cfg"
            onWheel={(e) => {
              const k = Math.min(
                4,
                Math.max(0.15, view.k * (e.deltaY < 0 ? 1.12 : 0.89))
              );
              setView({ ...view, k });
            }}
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
              {[["t", "#3fb950"], ["f", "#f47067"], ["j", "#8b9bc0"], ["c", "#d29922"]].map(
                ([id, col]) => (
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
                )
              )}
            </defs>
            <g
              transform={`translate(${view.x},${view.y}) scale(${view.k})`}
            >
              {/* edges */}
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
                      strokeWidth={1.4 / view.k < 1 ? 1 : 1.4}
                      opacity={0.85}
                      markerEnd={`url(#${mk})`}
                    />
                  );
                })
              )}
              {/* nodes */}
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
                    <text x={8} y={14} className="ghead mono">
                      {start} · {b.instruction_count} ins
                    </text>
                    {b.instructions.slice(0, MAX_LINES).map((ins, j) => (
                      <text
                        key={ins.va}
                        x={8}
                        y={HEAD_H + 10 + j * LINE_H}
                        className="gins mono"
                      >
                        {ins.mnemonic}{" "}
                        {ins.operands.length > 24
                          ? ins.operands.slice(0, 24) + "…"
                          : ins.operands}
                      </text>
                    ))}
                    {b.instructions.length > MAX_LINES && (
                      <text
                        x={8}
                        y={HEAD_H + 10 + MAX_LINES * LINE_H}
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
  );
}

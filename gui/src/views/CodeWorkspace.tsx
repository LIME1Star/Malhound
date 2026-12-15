import { edgePoints, edgeSvgPath, layoutCfg } from "../lib/cfglayout";
import { FIXTURE } from "../lib/fixture";
import { BlockSem, evidenceLines, nodeColor, readingGuide, wrapTitle, CAT_COLOR } from "../lib/graphlabel";
import { buildView, GView } from "../lib/graphgroup";
import { buildCallGraph } from "../lib/callgraph";
import { CallGraph } from "./CallGraph";
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/bridge";
import { Sample } from "../lib/types";
import { AnalysisActions } from "../ui";
import { EvidenceBadge, EvidenceBadgeSvg } from "../badges";
import { confidenceBadge } from "../lib/evidence";

// Disassembly workspace, modeled on IDA Pro's disassembly view: a dense
// functions window, a linear listing with segment:address lines, byte
// columns, loc_ labels, branch arrows in the gutter, an IDA-style
// function header with cross-reference comments, and the control-flow
// graph in a docked pane. Splitters between the docks are draggable.
// All data comes from the orchestrator's get_cfg artifact; the GUI adds
// no analysis logic.

interface Ins {
  va: string;
  bytes: string;
  mnemonic: string;
  operands: string;
  callee?: string;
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
  name?: string;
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
  semantics?: {
    blocks: Record<string, BlockSem>;
    functions: Record<string, { summary: string; categories: string[]; confidence: string }>;
    stats?: Record<string, number>;
  } | null;
}

const NODE_W = 216;
const LINE_H = 14;
const HEAD_H = 22;
const MAX_LINES = 4;
const TITLE_CH = 29;
const TITLE_LH = 14;
const ROW_H = 17; // listing row height; gutter geometry depends on it
const GUTTER_W = 56;
const LANE_MAX = 7;

function nodeHeight(b: Block | undefined, title: string, grouped: boolean,
                    status?: string): number {
  const tl = title ? wrapTitle(title, TITLE_CH, 2).length : 0;
  const sl = status ? 1 : 0;
  const body = grouped || !b ? LINE_H : Math.min(b.instructions.length, MAX_LINES) * LINE_H;
  return HEAD_H + tl * TITLE_LH + sl * TITLE_LH + body + 8;
}

function hex8(va: string): string {
  return parseInt(va, 16).toString(16).toUpperCase().padStart(8, "0");
}
function subName(va: string): string {
  return "sub_" + hex8(va);
}
function locName(va: string): string {
  return "loc_" + hex8(va);
}
function fmtBytes(b: string): string {
  const pairs = (b ?? "").replace(/\s+/g, "").toUpperCase();
  return (pairs.match(/../g) ?? []).join(" ").padEnd(23, " ");
}

const REGS = new Set([
  "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp",
  "r8","r9","r10","r11","r12","r13","r14","r15",
  "eax","ebx","ecx","edx","esi","edi","ebp","esp",
  "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d",
  "ax","bx","cx","dx","al","bl","cl","dl","ah","bh","ch","dh",
  "sil","dil","bpl","spl",
]);

// Syntax coloring for one operand string: registers blue, immediates
// pink, size/ptr keywords teal, known branch/call targets cyan.
function Ops({ text, targets }: { text: string; targets: Set<string> }) {
  const out: React.ReactNode[] = [];
  const re = /(0x[0-9a-fA-F]+|\[|\]|\+|-|\b(?:byte|word|dword|qword|ptr)\b|[a-zA-Z_][a-zA-Z0-9_]*|,|\s+|.)/g;
  let m: RegExpExecArray | null;
  let k = 0;
  while ((m = re.exec(text))) {
    const t = m[0];
    let cls = "";
    if (/^0x[0-9a-fA-F]+$/.test(t)) {
      const norm = "0x" + parseInt(t, 16).toString(16);
      cls = targets.has(norm) ? "op-t" : "op-n";
    } else if (REGS.has(t.toLowerCase())) cls = "op-r";
    else if (/^(byte|word|dword|qword|ptr)$/i.test(t)) cls = "op-k";
    out.push(
      <span key={k++} className={cls || undefined}>
        {t}
      </span>
    );
  }
  return <>{out}</>;
}

// Layered layout from lib/cfglayout (barycenter ordering, centered rows,
// iterative back-edge detection). Deterministic; no physics.
function layout(fn: Fn, blockMap: Map<string, Block>, gv: GView) {
  const out = new Map<string, (Edge & { hidden: number })[]>();
  for (const e of gv.edges) {
    if (!out.has(e.from)) out.set(e.from, []);
    out.get(e.from)!.push(e);
  }
  const nodes = gv.nodes.map((n) => ({
    id: n.id,
    h: nodeHeight(blockMap.get(n.id), n.title, n.members.length > 1, n.status),
  }));
  const r = layoutCfg(
    nodes,
    gv.edges.map((e) => ({ from: e.from, to: e.to })),
    fn.va,
    NODE_W,
    40,
    64
  );
  const pos = new Map<string, { x: number; y: number; h: number }>();
  for (const n of nodes) {
    const p = r.pos.get(n.id)!;
    pos.set(n.id, { x: p.x, y: p.y, h: n.h });
  }
  return { pos, out, back: r.back, routes: r.routes, width: r.width, height: r.height };
}

function edgeColor(t: string): string {
  switch (t) {
    case "cond_true":
      return "#579a79";
    case "cond_false":
      return "#b45f56";
    case "call":
      return "#c28d43";
    default:
      return "#6397c5";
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

// One row of the linear listing.
type Row =
  | { type: "hdr"; text: string }
  | { type: "label"; va: string }
  | { type: "ins"; ins: Ins; blk: string };

export function CodeWorkspace({
  sample,
  onRan,
}: {
  sample: Sample | null;
  onRan?: () => void;
}) {
  const [cfg, setCfg] = useState<Cfg | null>(null);
  // The function list and counts arrive as a summary; the full artifact is
  // fetched only by the panes that need instructions. Entering the call
  // graph therefore never pulls the whole 182 MB artifact.
  const [sum, setSum] = useState<any>(null);
  const [err, setErr] = useState("");
  const [filter, setFilter] = useState("");
  const [fnSel, setFnSel] = useState<string>(
    (FIXTURE as any)?.initialFn ?? ""
  );
  const [blkSel, setBlkSel] = useState<string>("");
  const [insSel, setInsSel] = useState<Ins | null>(null);
  const [notes, setNotes] = useState<any[]>([]);
  const fxTab = FIXTURE?.initialMidTab;
  const [legend, setLegend] = useState(!!FIXTURE?.initialLegend);
  const [midTab, setMidTab] = useState<"listing" | "pseudoc" | "callgraph">(
    fxTab === "pseudoc" ? "pseudoc" : fxTab === "callgraph" ? "callgraph" : "listing");
  const [pseudoc, setPseudoc] = useState<any>(null);
  // The call graph tab draws a server-selected neighbourhood, never the whole
  // call graph: a bounded view that states what it left out.
  const [cgView, setCgView] = useState<any>(null);
  // What the tab holds: summary + selection + at most one open detail, as one
  // answer with its measured size. The server refuses the whole answer when
  // the three together cross the viewer budget.
  const [cgBundle, setCgBundle] = useState<any>(null);
  const [cgRefusal, setCgRefusal] = useState<any>(null);
  const [cgDetail, setCgDetail] = useState<any>(null);
  const [detailBlock, setDetailBlock] = useState<string | null>(null);
  const [cgLoading, setCgLoading] = useState(false);
  // Every bundle request takes a ticket; only the newest one may write to the
  // panel, so a slow answer for an earlier node cannot land under the node
  // being looked at now.
  const cgSeq = useRef(0);
  const [cgDepth, setCgDepth] = useState(2);
  const [cgCap, setCgCap] = useState<number>(
    (FIXTURE as any)?.initialCgCap ?? 12
  );
  const [noteKind, setNoteKind] = useState("comment");
  const [noteText, setNoteText] = useState("");
  const [view, setView] = useState({ x: 20, y: 20, k: 1 });
  const [leftW, setLeftW] = useState(264);
  const [rightW, setRightW] = useState(560);
  const drag = useRef<{ x: number; y: number } | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const graphRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!sample) return;
    setNotes([]);
    setPseudoc(null);
    api.listAddressNotes(sample.id).then(setNotes).catch(() => {});
  }, [sample?.id]);

  const openPseudoc = () => setMidTab("pseudoc");

  useEffect(() => {
    if (midTab !== "pseudoc" || !sample || pseudoc) return;
    api.runPseudoc(sample.id).then(setPseudoc).catch((e) =>
      setPseudoc({ available: false, note: String(e) }));
  }, [midTab, sample?.id, pseudoc]);

  const saveNote = () => {
    if (!sample || !insSel) return;
    api
      .setAddressNote(sample.id, insSel.va, noteKind, noteText.trim())
      .then(() => api.listAddressNotes(sample.id).then(setNotes))
      .then(() => setNoteText(""))
      .catch(() => {});
  };

  useEffect(() => {
    // On the call-graph tab the summary arrives inside the one bundle answer,
    // so the tab never asks for it separately.
    if (!sample || midTab === "callgraph") return;
    api
      .getCfgSummary(sample.id)
      .then((c: any) => {
        if (!c?.available) return;
        setSum(c);
        // the function list arrives with the summary, so the selection can be
        // made before any instruction payload is fetched
        setFnSel((cur) => cur || FIXTURE?.initialFn || c.functions?.[0]?.va || "");
      })
      .catch(() => {});
  }, [sample?.id, midTab]);

  // The full artifact is fetched only by the panes that read instructions.
  // The call-graph tab never asks for it.
  useEffect(() => {
    if (!sample || midTab === "callgraph" || cfg) return;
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
        setFnSel(
          (cur) =>
            cur ||
            FIXTURE?.initialFn ||
            c.functions[0]?.va ||
            ""
        );
      })
      .catch((e) => setErr(String(e)));
  }, [sample?.id, midTab, cfg]);

  // The call-graph tab holds three things at once - the summary, the selection
  // and at most one open detail - so it asks for them in one answer and the
  // server measures that whole answer against the viewer budget. One ticket
  // per request: only the newest answer may write to the tab, so a slow answer
  // for an earlier node can never appear under the node selected now.
  useEffect(() => {
    if (!sample || midTab !== "callgraph") return;
    const seq = ++cgSeq.current;
    setCgLoading(true);
    // Nothing from the previous node stays on screen while this one loads:
    // a panel headed with a new function and filled with the old block's
    // instructions is worse than an empty one.
    setCgDetail((cur: any) =>
      cur && detailBlock && cur.block?.start === detailBlock ? cur : null);
    api
      .getGraphBundle(
        sample.id,
        fnSel || undefined,
        cgCap === 0 ? 100 : cgCap,
        cgCap === 0 ? "all" : undefined,
        detailBlock,
        cgDepth
      )
      .then((b: any) => {
        if (seq !== cgSeq.current) return;
        setCgLoading(false);
        if (!b?.available) {
          setCgView(null);
          setCgBundle(null);
          setCgDetail(null);
          setCgRefusal(b ?? { available: false, note: "no answer" });
          return;
        }
        setCgRefusal(null);
        setCgBundle(b);
        setCgView(b.view ?? null);
        // A detail travels with the block it belongs to; anything else is not
        // shown at all.
        setCgDetail(
          b.detail && b.detail.block && b.detail.block.start === detailBlock
            ? b.detail
            : null
        );
        if (b.summary?.available) setSum(b.summary);
        // the answer names the function it was centred on, so the selection
        // can be made from the bundle alone
        setFnSel((cur) => cur || b.view?.focus || "");
      })
      .catch(() => {
        if (seq !== cgSeq.current) return;
        setCgLoading(false);
        setCgView(null);
        setCgBundle(null);
        setCgDetail(null);
        setCgRefusal(null);
      });
  }, [sample?.id, fnSel, midTab, cgCap, cgDepth, detailBlock]);

  // Preview harnesses can open a node's detail immediately, so a screenshot
  // can show what a reader sees after pressing it.
  const fxDetailDone = useRef(false);
  useEffect(() => {
    const fx: any = FIXTURE;
    if (fxDetailDone.current || midTab !== "callgraph" || !fnSel) return;
    const want = fx?.initialCgDetailNode || (fx?.initialCgDetail ? fnSel : null);
    if (want) {
      fxDetailDone.current = true;
      setDetailBlock(want);
    }
  }, [fnSel, midTab]);

  const blockMap = useMemo(
    () => new Map((cfg?.blocks ?? []).map((b) => [b.start, b])),
    [cfg]
  );
  const meta = (cfg ?? sum) as Cfg | null;
  const fn = meta?.functions?.find(
    (f) => f.va.toLowerCase() === fnSel.toLowerCase()
  );
  const [showAll, setShowAll] = useState(false);
  useEffect(() => setShowAll(false), [fnSel]);
  const gview = useMemo<GView | null>(() => {
    if (!fn || !cfg) return null;
    const sems = cfg.semantics?.blocks;
    const starts = new Set(fn.blocks);
    const nodes = fn.blocks.filter((v) => blockMap.has(v)).map((v) => ({
      id: v,
      kind: sems?.[v]?.kind ?? "plain",
      title: sems?.[v]?.title ?? "",
      confidence: sems?.[v]?.confidence ?? "unknown",
      status: sems?.[v]?.status,
      ninstr: blockMap.get(v)!.instructions.length,
    }));
    const edges = cfg.edges.filter((e) => starts.has(e.from) && starts.has(e.to));
    // no labels (older artifact): show every block as before, no grouping
    if (!sems) {
      return { nodes: nodes.map((n) => ({ ...n, repId: n.id, members: [n.id], hidden: 0 })),
        edges: edges.map((e) => ({ ...e, hidden: 0 })), mode: "full",
        totalBlocks: nodes.length, hiddenBlocks: 0, omittedInteresting: 0 };
    }
    return buildView(nodes, edges, fn.va, showAll ? Infinity : 25, 15);
  }, [fn, cfg, blockMap, showAll]);
  const lay = useMemo(
    () => (fn && gview ? layout(fn, blockMap, gview) : null),
    [fn, blockMap, gview]
  );

  // Persistent renames: a "label" note at a function's entry address
  // replaces its sub_XXXXXXXX name everywhere in this workspace.
  const labels = useMemo(() => {
    const m = new Map<string, string>();
    for (const n of notes)
      if (n.kind === "label") m.set(n.address.toLowerCase(), n.body);
    return m;
  }, [notes]);
  // Names the analysis itself supplied (e.g. PLT stubs named from the
  // relocation table: "socket@plt"). Analyst labels still win.
  const fnNames = useMemo(() => {
    const m = new Map<string, string>();
    for (const f of meta?.functions ?? [])
      if (f.name) m.set(f.va.toLowerCase(), f.name);
    return m;
  }, [meta]);
  const nameOf = (va: string) =>
    labels.get(va.toLowerCase()) ?? fnNames.get(va.toLowerCase()) ?? subName(va);

  // Cross-references: call edges that cross the selected function's
  // boundary, grouped as callers (into it) and callees (out of it).
  const xrefs = useMemo(() => {
    if (!cfg || !fn) return { callees: [] as string[], callers: [] as string[] };
    const mine = new Set(fn.blocks);
    const owner = new Map<string, string>();
    for (const f of cfg.functions)
      for (const b of f.blocks ?? []) owner.set(b, f.va);
    const callees = new Set<string>();
    const callers = new Set<string>();
    for (const e of cfg.edges) {
      if (e.type !== "call") continue;
      const fromFn = owner.get(e.from);
      const toFn = owner.get(e.to);
      if (mine.has(e.from) && toFn && toFn !== fn.va) callees.add(toFn);
      if (mine.has(e.to) && fromFn && fromFn !== fn.va) callers.add(fromFn);
    }
    return { callees: [...callees].sort(), callers: [...callers].sort() };
  }, [cfg, fn]);

  const fns = useMemo(() => {
    const all = meta?.functions ?? [];
    const f = filter.trim().toLowerCase();
    const list = f
      ? all.filter(
          (x) =>
            x.va.toLowerCase().includes(f) ||
            nameOf(x.va).toLowerCase().includes(f) ||
            (x.kind ?? "").includes(f)
        )
      : all;
    return [...list].sort((a, b) => parseInt(a.va, 16) - parseInt(b.va, 16));
  }, [meta, filter]);

  // Flatten the selected function into listing rows (IDA function header,
  // loc_ labels, instructions) and index them for the gutter arrows.
  const { rows, rowOf } = useMemo(() => {
    const rows: Row[] = [];
    const rowOf = new Map<string, number>(); // va -> row index
    if (!fn) return { rows, rowOf };
    rows.push({ type: "hdr", text: "; =============== S U B R O U T I N E =======================================" });
    rows.push({
      type: "hdr",
      text: `; kind: ${fn.kind}${fn.candidate ? "  (candidate)" : ""}`,
    });
    for (const c of xrefs.callers)
      rows.push({ type: "hdr", text: `; CODE XREF from ${nameOf(c)}` });
    if (xrefs.callees.length)
      rows.push({
        type: "hdr",
        text: `; calls: ${xrefs.callees.map(nameOf).join(", ")}`,
      });
    rows.push({ type: "label", va: fn.va });
    const sorted = (fn.blocks ?? [])
      .slice()
      .sort((a, b) => parseInt(a, 16) - parseInt(b, 16));
    for (const start of sorted) {
      const b = blockMap.get(start);
      if (!b) continue;
      if (start.toLowerCase() !== fn.va.toLowerCase())
        rows.push({ type: "label", va: start });
      for (const ins of b.instructions) {
        rowOf.set(ins.va.toLowerCase(), rows.length);
        rows.push({ type: "ins", ins, blk: start });
      }
    }
    return { rows, rowOf };
  }, [fn, blockMap, xrefs]);

  // Gutter arrows for intra-function flow edges. Lane assignment is a
  // greedy interval coloring, capped at LANE_MAX lanes.
  const arrows = useMemo(() => {
    if (!fn || !cfg) return { paths: [] as React.ReactNode[], height: 0 };
    const mine = new Set(fn.blocks.map((b) => b.toLowerCase()));
    const lastIns = (start: string) => {
      const b = blockMap.get(start);
      return b?.instructions[b.instructions.length - 1];
    };
    const ev: { s: number; t: number; type: string }[] = [];
    for (const e of cfg.edges) {
      if (!mine.has(e.from.toLowerCase()) || !mine.has(e.to.toLowerCase()))
        continue;
      if (e.type === "call") continue;
      const src = lastIns(e.from);
      if (!src) continue;
      const si = rowOf.get(src.va.toLowerCase());
      const ti = rowOf.get(
        (blockMap.get(e.to)?.instructions[0]?.va ?? "").toLowerCase()
      );
      if (si == null || ti == null || si === ti) continue;
      ev.push({ s: si, t: ti, type: e.type });
    }
    ev.sort((a, b) => Math.abs(b.t - b.s) - Math.abs(a.t - a.s));
    const lanes: [number, number][] = [];
    const paths: React.ReactNode[] = [];
    for (const e of ev) {
      const lo = Math.min(e.s, e.t);
      const hi = Math.max(e.s, e.t);
      let lane = -1;
      for (let l = 0; l < lanes.length && l < LANE_MAX; l++) {
        const [a, b] = lanes[l];
        if (hi < a || lo > b) {
          lane = l;
          lanes[l] = [lo, hi];
          break;
        }
      }
      if (lane === -1) {
        if (lanes.length >= LANE_MAX) continue;
        lane = lanes.length;
        lanes.push([lo, hi]);
      }
      const x = 7 + lane * 6.5;
      const y1 = e.s * ROW_H + ROW_H / 2;
      const y2 = e.t * ROW_H + ROW_H / 2;
      const col = edgeColor(e.type);
      paths.push(
        <polyline
          key={`${e.s}-${e.t}-${lane}`}
          points={`${GUTTER_W - 4},${y1} ${x},${y1} ${x},${y2} ${GUTTER_W - 12},${y2}`}
          fill="none"
          stroke={col}
          strokeWidth={1.3}
          opacity={0.9}
        />,
        <polygon
          key={`h${e.s}-${e.t}-${lane}`}
          points={`${GUTTER_W - 12},${y2 - 3} ${GUTTER_W - 12},${y2 + 3} ${GUTTER_W - 5},${y2}`}
          fill={col}
        />
      );
    }
    return { paths, height: rows.length * ROW_H };
  }, [fn, cfg, blockMap, rowOf, rows.length]);

  // All branch/call targets inside this function, for operand coloring.
  const targets = useMemo(() => {
    const s = new Set<string>();
    for (const b of fn?.blocks ?? []) s.add(b.toLowerCase());
    for (const f of cfg?.functions ?? []) s.add(f.va.toLowerCase());
    return s;
  }, [fn, cfg]);

  const fitGraph = useCallback(() => {
    if (!lay || !graphRef.current) return;
    const el = graphRef.current;
    const w = el.clientWidth - 48;
    const h = el.clientHeight - 48;
    if (w <= 0 || h <= 0) return;
    const fw = lay.width + (lay.back.size ? 56 : 0); // room for back-edge loops
    // whole-graph fit, but never below 25% (unreadable): a graph that
    // needs less opens at 25% centered on the entry block, and the
    // analyst pans. Hard floor, including when width is the limiter.
    const kW = Math.min(1, w / fw);
    // Readable at a glance: labels are ~11px, so below ~60% they are not
    // legible. When the width allows 60%, open at 60% from the top and let
    // the analyst scroll down the graph instead of shrinking it.
    const kAll = Math.max(Math.min(kW, h / lay.height), Math.min(kW, 0.6));
    if (kAll >= 0.25) {
      setView({ x: 24 + Math.max(0, (w - fw * kAll) / 2), y: 24, k: kAll });
      return;
    }
    const e = lay.pos.get(fn!.va) ?? { x: 0, y: 0, h: 0 };
    setView({ x: 24 + w / 2 - (e.x + NODE_W / 2) * 0.25, y: 24, k: 0.25 });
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
          Run "Recursive disasm" from the toolbar first.
        </span>
      </div>
    );
  if (!meta) return <div className="empty">Loading CFG…</div>;
  // The panes that read instructions still need the full artifact; the call
  // graph does not, and says so instead of pretending to be empty.
  if (!cfg && midTab !== "callgraph")
    return <div className="empty">Loading the instruction listing…</div>;

  const cov = cfg?.coverage ?? meta?.coverage ?? {};

  return (
    <div className="codews-wrap">
      <AnalysisActions sample={sample} only={["cfg"]} onRan={onRan} />
      <div className="codews">
        {/* functions window */}
        <div className="code-left" style={{ width: leftW }}>
          <div className="fnwin-head">
            <span className="fw-addr">Address</span>
            <span className="fw-name">Function</span>
            <span className="fw-kind">Kind</span>
          </div>
          <input
            className="fnfilter"
            placeholder="filter…"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          <div className="fnlist">
            {fns.slice(0, 3000).map((f) => (
              <div
                key={f.va}
                className={"fnrow idarow" + (f.va === fnSel ? " sel" : "")}
                onClick={() => {
                  setFnSel(f.va);
                  setDetailBlock(null);
                  setBlkSel("");
                  setInsSel(null);
                }}
                title={f.note}
              >
                <span className="fw-addr mono op-t">{hex8(f.va)}</span>
                <span className="fw-name mono">{nameOf(f.va)}{f.candidate ? "*" : ""}</span>
                <span className="fw-kind">{f.kind}</span>
              </div>
            ))}
          </div>
          <div className="covbox">
            coverage {Math.round((cov.reached_fraction ?? 0) * 1000) / 10}% (
            {cov.reached_bytes}/{cov.executable_bytes} bytes)
            <span className="note">
              {cov.mode === "linear_sweep"
                ? " - decoded bytes from a linear sweep, not reachability"
                : cov.mode
                  ? " - " + cov.mode
                  : ""}
            </span>
            <div className="covbar">
              <div style={{ width: `${(cov.reached_fraction ?? 0) * 100}%` }} />
            </div>
            <div className="note" style={{ marginTop: 6 }}>
              {cov.note}
            </div>
          </div>
        </div>

        <Splitter onDrag={(dx) => setLeftW((w) => Math.min(480, Math.max(190, w + dx)))} />

        {/* linear listing / pseudocode */}
        <div className="code-mid">
          <div className="codetabs">
            <button
              className={"codetab" + (midTab === "listing" ? " sel" : "")}
              onClick={() => setMidTab("listing")}
            >
              Listing
            </button>
            <button
              className={"codetab" + (midTab === "pseudoc" ? " sel" : "")}
              onClick={openPseudoc}
              title="Pseudo-C: structured where the control flow fits a known shape, explicit gotos elsewhere; no type recovery; unlifted instructions kept as asm comments"
            >
              Pseudocode
            </button>
            <button
              className={"codetab" + (midTab === "callgraph" ? " sel" : "")}
              onClick={() => setMidTab("callgraph")}
              title="Who calls this function and what it calls, with behaviors rolled up from callees"
            >
              Call graph
            </button>
          </div>
          {midTab === "callgraph" && fn && (
            <div style={{ overflow: "auto", flex: 1 }}>
              <CallGraph cfg={cfg} focus={fn.va} nameOf={nameOf}
                view={cgView} depth={cgDepth} onDepth={setCgDepth}
                nodeCap={cgCap} onNodeCap={setCgCap}
                detail={cgDetail} detailFor={detailBlock}
                detailLoading={cgLoading && !!detailBlock}
                budget={cgBundle}
                refusal={cgRefusal}
                onFallback={() => { setDetailBlock(null); setCgCap(100); }}
                onOpenDetail={(b) => setDetailBlock((cur) => (cur === b ? null : b))}
                onPick={(va) => { setFnSel(va); setDetailBlock(va); }} />
            </div>
          )}
          {midTab === "pseudoc" && cfg && (
            <div className="pseudocview mono">
              {!pseudoc ? (
                <div className="empty">Lifting…</div>
              ) : !pseudoc.available ? (
                <div className="empty">
                  {pseudoc.note || "Pseudocode unavailable."}
                </div>
              ) : (
                (() => {
                  const key = fnSel
                    ? "sub_" + hex8(fnSel)
                    : Object.keys(pseudoc.pseudocode)[0];
                  const text =
                    pseudoc.pseudocode[key] ??
                    pseudoc.pseudocode[Object.keys(pseudoc.pseudocode)[0]];
                  return (
                    <>
                      <div className="pseudoc-meta">
                        {key} — stage {pseudoc.stage} lifting. Not C
                        decompilation: no type recovery, no control-flow
                        structuring; unrecognized instructions are preserved
                        as asm comments.
                      </div>
                      <pre>{text}</pre>
                    </>
                  );
                })()
              )}
            </div>
          )}
          {midTab === "listing" && cfg && (
          <div className="inslist ida-list" ref={listRef}>
            <svg
              className="gutter"
              width={GUTTER_W}
              height={arrows.height}
              style={{ minHeight: "100%" }}
            >
              {arrows.paths}
            </svg>
            {rows.map((r, idx) => {
              if (r.type === "hdr")
                return (
                  <div key={idx} className="lrow lhdr mono">
                    {r.text}
                  </div>
                );
              if (r.type === "label") {
                const isFn = r.va.toLowerCase() === fn?.va.toLowerCase();
                return (
                  <div
                    key={idx}
                    data-blk={r.va}
                    className={"lrow llabel mono" + (blkSel === r.va ? " blksel" : "")}
                  >
                    {isFn ? nameOf(r.va) : locName(r.va)}:
                  </div>
                );
              }
              const i = r.ins;
              const sel = insSel?.va === i.va;
              return (
                <div
                  key={idx}
                  className={
                    "lrow lins mono" +
                    (sel ? " inssel" : blkSel === r.blk ? " inblk" : "")
                  }
                  onClick={() => {
                    setInsSel(i);
                    setBlkSel(r.blk);
                  }}
                >
                  <span className="lseg">text:</span>
                  <span className="laddr">{hex8(i.va)}</span>
                  <span className="lbytes">{fmtBytes(i.bytes)}</span>
                  <span className="lmn">{i.mnemonic}</span>
                  <span className="lop">
                    <Ops text={i.operands} targets={targets} />
                  </span>
                  {i.callee && (
                    <span style={{ color: "#6a9955", marginLeft: 12 }}>
                      ; {i.callee}
                    </span>
                  )}
                  {notes.some(
                    (n) =>
                      n.address.toLowerCase() === i.va.toLowerCase() &&
                      n.kind === "bookmark"
                  ) && <span className="lbookmark">★</span>}
                  {notes
                    .filter(
                      (n) =>
                        n.address.toLowerCase() === i.va.toLowerCase() &&
                        (n.kind === "comment" || n.kind === "label")
                    )
                    .map((n) => (
                      <span key={n.kind} className={"lcomment " + n.kind}>
                        {"  ; "}
                        {n.kind === "label" ? n.body + ":" : n.body}
                      </span>
                    ))}
                </div>
              );
            })}
          </div>
          )}
          {insSel && (
            <div className="insdetail">
              <span className="mono insd-va">
                text:{hex8(insSel.va)}
              </span>
              <span className="mono insd-bytes">{fmtBytes(insSel.bytes)}</span>
              <span className="mono insd-text">
                {insSel.mnemonic} {insSel.operands}
              </span>
              <span className="note">{locName(blkSel)}</span>
              <span className="insd-annotate">
                <select
                  value={noteKind}
                  onChange={(e) => setNoteKind(e.target.value)}
                >
                  <option value="comment">comment</option>
                  <option value="label">label</option>
                  <option value="bookmark">bookmark</option>
                </select>
                <input
                  placeholder="analyst note at this address…"
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && saveNote()}
                />
                <button className="tb-btn" onClick={saveNote}>
                  Save
                </button>
                <button
                  className="tb-btn"
                  title="Remove this kind of note at this address"
                  onClick={() => {
                    if (!sample || !insSel) return;
                    api
                      .setAddressNote(sample.id, insSel.va, noteKind, "")
                      .then(() => api.listAddressNotes(sample.id).then(setNotes))
                      .catch(() => {});
                  }}
                >
                  Clear
                </button>
              </span>
              {notes
                .filter(
                  (n) => n.address.toLowerCase() === insSel.va.toLowerCase()
                )
                .map((n) => (
                  <span key={n.kind} className={"note note-" + n.kind}>
                    {n.kind}: {n.body}
                  </span>
                ))}
            </div>
          )}
        </div>

        {midTab !== "callgraph" && (
          <Splitter
            onDrag={(dx) => setRightW((w) => Math.min(1100, Math.max(320, w - dx)))}
          />
        )}

        {/* control-flow graph */}
        <div
          className="code-right"
          style={{ width: rightW, display: midTab === "callgraph" ? "none" : undefined }}
          ref={graphRef}
        >
          <div className="graphbar">
            <span className="pane-title" style={{ border: 0, padding: 0 }}>
              Graph view — {fn ? `${fn.blocks?.length ?? (fn as any).block_count ?? 0} blocks` : ""}
              {gview && fn?.blocks && gview.nodes.length !== fn.blocks.length
                ? ` (${gview.nodes.length} nodes)` : ""}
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
              {gview && cfg?.semantics && fn && (fn.blocks?.length ?? 0) > 25 && (
                <button className="tb-btn" onClick={() => setShowAll((v) => !v)}
                  title="Overview shows only entry, exits, behaviors, API calls and loops">
                  {gview.mode === "overview" ? "Show all" : "Overview"}
                </button>
              )}
              <button className={"tb-btn" + (legend ? " sel" : "")}
                onClick={() => setLegend((v) => !v)} title="How to read this graph">
                ?
              </button>
              <button className="tb-btn" onClick={fitGraph} title="Fit to pane">
                Fit
              </button>
            </div>
          </div>
          {gview?.mode === "overview" && (
            <div className="gsum">
              Overview: {gview.nodes.length} of {gview.totalBlocks} blocks shown.
              {" "}{gview.hiddenBlocks} hidden; arrows marked "+N" skip N hidden blocks.
              {gview.omittedInteresting > 0 &&
                ` ${gview.omittedInteresting} more interesting nodes are hidden by the ${gview.nodes.length}-node cap. Use Show all.`}
            </div>
          )}
          {fn && cfg?.semantics?.functions?.[fn.va] && (
            <div className="gsum">
              <b>{cfg!.semantics.functions[fn.va].summary}</b>
              <EvidenceBadge
                state={confidenceBadge(cfg!.semantics.functions[fn.va].confidence)}
                label={cfg!.semantics.functions[fn.va].confidence}
              />
            </div>
          )}
          {fn && cfg?.semantics && fn.blocks && (
            <div className="gsum gguide">
              {readingGuide(fn.blocks, cfg.semantics.blocks, fn.va,
                buildCallGraph(cfg.functions, cfg.edges).unresolved.get(fn.va) ?? 0)
                .map((l, i) => <div key={i}>{l}</div>)}
            </div>
          )}
          {legend && (
            <div className="gsum glegend">
              <div><b>Node title</b>: plain-language guess of what the block does, with a chip:
                observed (from an API name or instruction), inferred, or unknown.</div>
              <div><b>Stripe colour</b> = behavior of an API the block calls
                (capability, not proof of intent):</div>
              <div className="gkeys">
                {Object.entries(CAT_COLOR).map(([c, col]) => (
                  <span key={c}><i style={{ background: col }} />{c}</span>
                ))}
              </div>
              <div><b>Decision</b> blocks split into two arrows (taken / not taken).
                <b> Loop</b> = an arrow returns to an earlier block.
                <b> N blocks in a row</b> = merged straight-line code.
                <b> +N</b> on an arrow = N hidden blocks skipped.</div>
              <div>Click a node for the evidence behind its label.</div>
            </div>
          )}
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
                  ["t", "#579a79"],
                  ["f", "#b45f56"],
                  ["j", "#6397c5"],
                  ["c", "#c28d43"],
                ].map(([id, col]) => (
                  <marker
                    key={id}
                    id={"arr-" + id}
                    viewBox="0 0 10 10"
                    refX="9"
                    refY="5"
                    markerWidth="7"
                    markerHeight={7}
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
                    const back = lay.back.has(e.from + ">" + e.to);
                    const x1 = back ? a.x + NODE_W : a.x + NODE_W / 2;
                    const y1 = back ? a.y + a.h / 2 : a.y + a.h;
                    const x2 = back ? bpos.x + NODE_W : bpos.x + NODE_W / 2;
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
                    const side = lay.width + 24 + (i % 4) * 8;
                    return (
                      <g key={from + e.to + i}>
                      {e.hidden > 0 && (
                        <text x={(x1 + x2) / 2 + 6} y={(y1 + y2) / 2}
                          className="gskip">+{e.hidden}</text>
                      )}
                      <path
                        d={
                          back
                            ? `M ${x1} ${y1} C ${side} ${y1}, ${side} ${y2}, ${x2} ${y2}`
                            : edgeSvgPath(edgePoints({ x: x1, y: y1 }, { x: x2, y: y2 },
                                lay.routes.get(e.from + ">" + e.to) ?? []))
                        }
                        fill="none"
                        stroke={col}
                        strokeWidth={1.5}
                        opacity={0.85}
                        markerEnd={`url(#${mk})`}
                      />
                      </g>
                    );
                  })
                )}
                {gview!.nodes.map((gn) => {
                  const start = gn.id;
                  const b = blockMap.get(start);
                  const p = lay.pos.get(start);
                  if (!b || !p) return null;
                  const grouped = gn.members.length > 1;
                  const kind = blockKind(fn, b, lay.out.get(start));
                  const sem = cfg?.semantics?.blocks?.[gn.repId];
                  const title = cfg?.semantics ? gn.title : "";
                  const tlines = title ? wrapTitle(title, TITLE_CH, 2).length : 0;
                  const slines = sem?.status ? 1 : 0;
                  return (
                    <g
                      key={start}
                      transform={`translate(${p.x},${p.y})`}
                      onClick={() => scrollToBlock(gn.repId)}
                      className={
                        "gnode " + kind + (gn.members.includes(blkSel) ? " sel" : "")
                      }
                    >
                      <rect
                        width={NODE_W}
                        height={p.h}
                        rx={2}
                        className="grect"
                      />
                      {nodeColor(sem) && (
                        <rect width={4} height={p.h} rx={2}
                          fill={nodeColor(sem)!} />
                      )}
                      <text x={9} y={15} className="ghead mono">
                        {locName(start)}
                      </text>
                      {sem && (
                        <>
                          <text x={NODE_W - 28} y={15} textAnchor="end"
                            className={"gconf " + gn.confidence}>
                            {gn.confidence}
                          </text>
                          <EvidenceBadgeSvg
                            state={confidenceBadge(gn.confidence)}
                            x={NODE_W - 23}
                            y={3}
                          />
                        </>
                      )}
                      {title && wrapTitle(title, TITLE_CH, 2).map((ln, j) => (
                        <text key={"t" + j} x={9} y={HEAD_H + 10 + j * TITLE_LH}
                          className="gtitle">{ln}</text>
                      ))}
                      {gn.status && (
                        <text x={9} y={HEAD_H + tlines * TITLE_LH + 11}
                          className="gstatus mono">{gn.status}</text>
                      )}
                      {grouped && (
                        <text x={9} y={HEAD_H + tlines * TITLE_LH + 11 + slines * TITLE_LH}
                          className="gmore mono">
                          {gn.members.length} blocks in a row, {gn.ninstr} instructions
                        </text>
                      )}
                      {!grouped && b.instructions.slice(0, MAX_LINES).map((ins, j) => (
                        <text
                          key={ins.va}
                          x={9}
                          y={HEAD_H + tlines * TITLE_LH + 11 + slines * TITLE_LH + j * LINE_H}
                          className="gins mono"
                        >
                          {ins.mnemonic}{" "}
                          {ins.operands.length > 26
                            ? ins.operands.slice(0, 26) + "…"
                            : ins.operands}
                        </text>
                      ))}
                      {!grouped && b.instructions.length > MAX_LINES && (
                        <text
                          x={9}
                          y={HEAD_H + tlines * TITLE_LH + 11 + slines * TITLE_LH + MAX_LINES * LINE_H}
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
          {fn && lay && graphRef.current && (lay.width * view.k > graphRef.current.clientWidth - 8 || lay.height * view.k > graphRef.current.clientHeight - 140) && (() => {
            const pw = graphRef.current!.clientWidth, ph = graphRef.current!.clientHeight;
            const sc = 96 / Math.max(lay.width, lay.height * 0.8, 1);
            const vx = -view.x / view.k, vy = -view.y / view.k;
            return (
              <svg className="gmini" width={lay.width * sc + 4} height={lay.height * sc + 4}
                onMouseDown={(e) => {
                  const r = (e.currentTarget as SVGElement).getBoundingClientRect();
                  const gx = (e.clientX - r.left) / sc, gy = (e.clientY - r.top) / sc;
                  setView((v) => ({ ...v, x: pw / 2 - gx * v.k, y: ph / 2 - gy * v.k }));
                  e.stopPropagation();
                }}>
                {[...lay.pos.entries()].map(([id, q]) => (
                  <rect key={id} x={q.x * sc + 2} y={q.y * sc + 2} width={NODE_W * sc}
                    height={Math.max(2, q.h * sc)} className="gminin" />
                ))}
                <rect x={vx * sc + 2} y={vy * sc + 2} width={(pw / view.k) * sc}
                  height={(ph / view.k) * sc} className="gminiv" />
              </svg>
            );
          })()}
          {blkSel && cfg?.semantics?.blocks?.[blkSel] && (
            <div className="gwhy">
              <div><b>{cfg!.semantics.blocks[blkSel].title}</b>
                <EvidenceBadge
                  state={confidenceBadge(cfg!.semantics.blocks[blkSel].confidence)}
                  label={cfg!.semantics.blocks[blkSel].confidence}
                />
              </div>
              {evidenceLines(cfg!.semantics.blocks[blkSel]).map((l, i) => (
                <div key={i} className="gwhyl">{l}</div>
              ))}
              <div className="gwhyl faint">
                A behavior is what the API is documented to do. It shows
                capability, not proven intent.
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

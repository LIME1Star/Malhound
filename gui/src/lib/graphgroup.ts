// Grouping and collapsing for the function graph (0.2.5 G2). Pure.
//  1. chain merge: A->B where A's only out-edge is to B and B's only
//     in-edge is from A (B not the entry) become one node;
//  2. overview: a function that is still bigger than `threshold` nodes is
//     shown as its most informative nodes only (entry, exits, behaviors,
//     API calls, loop heads, unresolved jumps), capped at `cap`. Hidden
//     nodes are counted on the contracted edges and in the header; nothing
//     is hidden silently.

export interface GNodeIn {
  id: string;
  kind: string;        // graphsem kind
  title: string;
  confidence: string;
  status?: string;     // unresolved-call status shown on the node
  ninstr: number;
}
export interface GEdgeIn { from: string; to: string; type: string }
export interface GNode {
  id: string;          // id of the first member
  repId: string;       // member whose title/evidence represents the node
  members: string[];
  title: string;
  kind: string;
  confidence: string;
  status?: string;
  ninstr: number;
  hidden: number;      // blocks hidden behind this node in overview (0 = none)
}
export interface GEdge { from: string; to: string; type: string; hidden: number }
export interface GView {
  nodes: GNode[];
  edges: GEdge[];
  mode: "full" | "overview";
  totalBlocks: number;
  hiddenBlocks: number;       // blocks not represented by a visible node
  omittedInteresting: number; // interesting nodes dropped by the cap
}

const PRIORITY: Record<string, number> = {
  behavior: 9, api_call: 8, indirect: 7, loop: 6, entry: 5,
  decision: 4, internal_call: 3, exit: 2, plain: 1,
};
const INTERESTING = new Set(["behavior", "api_call", "indirect", "loop", "entry", "exit"]);

function best(ms: GNodeIn[]): GNodeIn {
  return ms.reduce((a, b) => ((PRIORITY[b.kind] ?? 0) > (PRIORITY[a.kind] ?? 0) ? b : a));
}

export function buildView(
  nodes: GNodeIn[], edges: GEdgeIn[], entry: string,
  threshold = 25, cap = 15
): GView {
  const ids = new Set(nodes.map((n) => n.id));
  const es = edges.filter((e) => ids.has(e.from) && ids.has(e.to));
  const outs = new Map<string, GEdgeIn[]>();
  const ins = new Map<string, GEdgeIn[]>();
  for (const n of nodes) { outs.set(n.id, []); ins.set(n.id, []); }
  const seen = new Set<string>();
  for (const e of es) {
    const k = e.from + ">" + e.to;
    if (seen.has(k)) continue;
    seen.add(k);
    outs.get(e.from)!.push(e);
    ins.get(e.to)!.push(e);
  }
  // 1. chain merge
  const next = new Map<string, string>();
  const hasPrev = new Set<string>();
  for (const n of nodes) {
    const o = outs.get(n.id)!;
    if (o.length !== 1) continue;
    const t = o[0].to;
    if (t === n.id || t === entry || ins.get(t)!.length !== 1) continue;
    next.set(n.id, t);
    hasPrev.add(t);
  }
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const group = new Map<string, string>(); // block id -> group id
  const gnodes: GNode[] = [];
  for (const n of nodes) {
    if (hasPrev.has(n.id)) continue;
    const mem: GNodeIn[] = [];
    let cur: string | undefined = n.id;
    const guard = new Set<string>();
    while (cur && !guard.has(cur)) { guard.add(cur); mem.push(byId.get(cur)!); cur = next.get(cur); }
    const b = best(mem);
    gnodes.push({
      id: n.id, repId: b.id, members: mem.map((m) => m.id), title: b.title, kind: b.kind,
      confidence: b.confidence, status: b.status,
      ninstr: mem.reduce((s, m) => s + m.ninstr, 0),
      hidden: 0,
    });
    for (const m of mem) group.set(m.id, n.id);
  }
  // a pure cycle of chained nodes would have no head; keep any left over
  for (const n of nodes) {
    if (group.has(n.id)) continue;
    gnodes.push({ id: n.id, repId: n.id, members: [n.id], title: n.title, kind: n.kind,
      confidence: n.confidence, status: n.status, ninstr: n.ninstr, hidden: 0 });
    group.set(n.id, n.id);
  }
  const gedges: GEdge[] = [];
  const gseen = new Set<string>();
  for (const e of es) {
    const a = group.get(e.from)!, b = group.get(e.to)!;
    if (a === b && next.get(e.from) === e.to) continue; // internal chain link
    const k = a + ">" + b + ">" + e.type;
    if (gseen.has(k)) continue;
    gseen.add(k);
    gedges.push({ from: a, to: b, type: e.type, hidden: 0 });
  }
  const total = nodes.length;
  const eg = group.get(entry) ?? entry;
  if (gnodes.length <= threshold) {
    return { nodes: gnodes, edges: gedges, mode: "full", totalBlocks: total,
      hiddenBlocks: 0, omittedInteresting: 0 };
  }
  // 2. overview
  const gById = new Map(gnodes.map((n) => [n.id, n]));
  const inter = gnodes.filter((n) => n.id === eg || INTERESTING.has(n.kind));
  inter.sort((a, b) => (b.id === eg ? 1 : 0) - (a.id === eg ? 1 : 0)
    || (PRIORITY[b.kind] ?? 0) - (PRIORITY[a.kind] ?? 0));
  const kept = inter.slice(0, cap);
  const omitted = inter.length - kept.length;
  const keep = new Set(kept.map((n) => n.id));
  const gout = new Map<string, GEdge[]>();
  for (const n of gnodes) gout.set(n.id, []);
  for (const e of gedges) gout.get(e.from)!.push(e);
  const cedges: GEdge[] = [];
  const cseen = new Set<string>();
  for (const u of kept) {
    // walk through hidden nodes only
    const stack: [string, number][] = [];
    const vis = new Set<string>([u.id]);
    for (const e of gout.get(u.id)!) stack.push([e.to, 0]);
    // direct edges keep their type; contracted ones are plain jumps
    for (const e of gout.get(u.id)!) {
      if (keep.has(e.to)) {
        const k = u.id + ">" + e.to;
        if (!cseen.has(k)) { cseen.add(k); cedges.push({ ...e, hidden: 0 }); }
      }
    }
    let hiddenCount = new Map<string, number>();
    const walk: [string, number][] = [];
    for (const e of gout.get(u.id)!) if (!keep.has(e.to)) walk.push([e.to, gById.get(e.to)!.members.length]);
    while (walk.length) {
      const [x, h] = walk.pop()!;
      if (vis.has(x)) continue;
      vis.add(x);
      if (keep.has(x)) {
        const k = u.id + ">" + x;
        if (!cseen.has(k)) { cseen.add(k); cedges.push({ from: u.id, to: x, type: "jump", hidden: h - 0 }); }
        continue;
      }
      for (const e of gout.get(x)!) walk.push([e.to, h + (keep.has(e.to) ? 0 : gById.get(e.to)!.members.length)]);
    }
    void stack; void hiddenCount;
  }
  const vnodes = kept.map((n) => ({ ...n }));
  const shown = new Set(kept.flatMap((n) => n.members));
  return {
    nodes: vnodes, edges: cedges, mode: "overview", totalBlocks: total,
    hiddenBlocks: total - shown.size, omittedInteresting: omitted,
  };
}

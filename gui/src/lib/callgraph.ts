// Call-graph level view (0.2.5 G4). Pure. Builds the function-to-function
// call graph from CFG call edges, rolls behaviors up through callees, and
// extracts a bounded neighbourhood around one function.
//
// Honesty rules:
//  - an edge exists only where a direct call to another function's entry
//    was found; indirect/register calls are counted per function as
//    `unresolved` and never turned into edges;
//  - a rolled-up behavior says which callee it comes from and how many
//    calls away it is; it is never presented as the caller's own.

export interface FnIn { va: string; blocks: string[] }
export interface EdgeIn { from: string; to: string; type: string }
export interface FnSemIn { summary: string; categories: string[]; confidence: string; apis?: Record<string, string[]> }

export interface CallGraph {
  callees: Map<string, string[]>;
  callers: Map<string, string[]>;
  unresolved: Map<string, number>;
}

export function buildCallGraph(fns: FnIn[], edges: EdgeIn[]): CallGraph {
  const fnOf = new Map<string, string>();
  for (const f of fns) for (const b of f.blocks) if (!fnOf.has(b)) fnOf.set(b, f.va);
  const isFn = new Set(fns.map((f) => f.va));
  const callees = new Map<string, string[]>();
  const callers = new Map<string, string[]>();
  const unresolved = new Map<string, number>();
  for (const f of fns) { callees.set(f.va, []); callers.set(f.va, []); }
  const seen = new Set<string>();
  for (const e of edges) {
    if (e.type !== "call") continue;
    const a = fnOf.get(e.from);
    if (!a) continue;
    if (e.to === "0x-1") { unresolved.set(a, (unresolved.get(a) ?? 0) + 1); continue; }
    if (!isFn.has(e.to)) continue;
    const k = a + ">" + e.to;
    if (seen.has(k)) continue;
    seen.add(k);
    callees.get(a)!.push(e.to);
    callers.get(e.to)!.push(a);
  }
  return { callees, callers, unresolved };
}

export interface Rolled { cat: string; api: string; from: string; depth: number }

// behaviors reachable through callees (depth >= 1), nearest first.
export function rollup(
  g: CallGraph, sems: Record<string, FnSemIn> | undefined, start: string, maxDepth = 4
): Rolled[] {
  const out: Rolled[] = [];
  const own = new Set(sems?.[start]?.categories ?? []);
  const seen = new Set([start]);
  let frontier = [start];
  const have = new Set<string>();
  for (let depth = 1; depth <= maxDepth && frontier.length; depth++) {
    const next: string[] = [];
    for (const f of frontier)
      for (const c of g.callees.get(f) ?? []) {
        if (seen.has(c)) continue;
        seen.add(c);
        next.push(c);
        const sm = sems?.[c];
        for (const [cat, apis] of Object.entries(sm?.apis ?? {})) {
          if (own.has(cat) || have.has(cat)) continue;
          have.add(cat);
          out.push({ cat, api: apis[0], from: c, depth });
        }
      }
    frontier = next;
  }
  return out;
}

export interface Neighbourhood {
  nodes: string[];
  edges: { from: string; to: string }[];
  hiddenCallees: number; hiddenCallers: number;
}

// focus + direct callers (cap) + callees to `depth` (cap overall).
export function neighbourhood(
  g: CallGraph, focus: string, depth = 2, cap = 24
): Neighbourhood {
  const nodes = [focus];
  const set = new Set(nodes);
  const edges: { from: string; to: string }[] = [];
  let hiddenCallees = 0, hiddenCallers = 0;
  const callers = g.callers.get(focus) ?? [];
  for (const c of callers) {
    if (c === focus) continue;
    if (nodes.length >= Math.floor(cap / 3) + 1) { hiddenCallers++; continue; }
    nodes.push(c); set.add(c); edges.push({ from: c, to: focus });
  }
  let frontier = [focus];
  for (let d = 0; d < depth; d++) {
    const next: string[] = [];
    for (const f of frontier)
      for (const c of g.callees.get(f) ?? []) {
        if (!set.has(c)) {
          if (nodes.length >= cap) { hiddenCallees++; continue; }
          nodes.push(c); set.add(c); next.push(c);
        }
        if (set.has(c)) edges.push({ from: f, to: c });
      }
    frontier = next;
  }
  return { nodes, edges, hiddenCallees, hiddenCallers };
}

// API leaf nodes (G4b): the Windows APIs a visible function itself calls,
// from its own blocks only (never from callees). Bounded: at most `perFn`
// per function and `cap` overall; the rest are counted, not dropped silently.
export interface ApiLeaf { id: string; from: string; api: string; cat: string }
export function apiLeaves(
  fnIds: string[], sems: Record<string, FnSemIn>, perFn = 3, cap = 12
): { leaves: ApiLeaf[]; hidden: number } {
  const leaves: ApiLeaf[] = [];
  let hidden = 0;
  for (const f of fnIds) {
    const apis = sems[f]?.apis ?? {};
    let n = 0;
    for (const cat of Object.keys(apis).sort()) {
      for (const api of apis[cat]) {
        if (n < perFn && leaves.length < cap) {
          leaves.push({ id: `api:${f}:${api}`, from: f, api, cat });
          n++;
        } else hidden++;
      }
    }
  }
  return { leaves, hidden };
}

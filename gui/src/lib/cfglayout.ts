// Layered CFG layout (Sugiyama style, simplified, deterministic):
//  1. back edges found by an iterative DFS from the entry (no recursion,
//     so a function with thousands of blocks cannot overflow the stack);
//  2. longest-path layering over forward edges;
//  3. barycenter ordering sweeps to cut edge crossings;
//  4. x placement pulls each node toward the mean x of its neighbours
//     without overlap, then every row is centered on the widest row.
// Pure and DOM-free so it is unit-tested under node.

export interface LNode { id: string; h: number }
export interface LEdge { from: string; to: string }
export interface LayoutResult {
  pos: Map<string, { x: number; y: number; layer: number }>;
  back: Set<string>; // "from>to" keys of back edges
  // forward edges spanning more than one layer: waypoints (centers) that
  // keep the edge in its own lane through the intermediate rows
  routes: Map<string, { x: number; y: number }[]>;
  width: number;
  height: number;
}

export function layoutCfg(
  nodes: LNode[], edges: LEdge[], entry: string,
  nodeW: number, gapX: number, gapY: number
): LayoutResult {
  const ids = new Set(nodes.map((n) => n.id));
  const out = new Map<string, string[]>();
  const inn = new Map<string, string[]>();
  for (const n of nodes) { out.set(n.id, []); inn.set(n.id, []); }
  const seen = new Set<string>();
  for (const e of edges) {
    if (!ids.has(e.from) || !ids.has(e.to)) continue;
    const k = e.from + ">" + e.to;
    if (seen.has(k)) continue;
    seen.add(k);
    out.get(e.from)!.push(e.to);
  }

  // 1. back edges: iterative DFS, roots = entry then any unvisited node
  const back = new Set<string>();
  const state = new Map<string, number>(); // 1 on stack, 2 done
  const roots = [entry, ...nodes.map((n) => n.id)].filter((r) => ids.has(r));
  for (const r of roots) {
    if (state.has(r)) continue;
    const stack: [string, number][] = [[r, 0]];
    state.set(r, 1);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const succ = out.get(top[0])!;
      if (top[1] < succ.length) {
        const t = succ[top[1]++];
        const s = state.get(t);
        if (s === 1) back.add(top[0] + ">" + t);
        else if (s === undefined) { state.set(t, 1); stack.push([t, 0]); }
      } else { state.set(top[0], 2); stack.pop(); }
    }
  }
  const fwd = new Map<string, string[]>();
  for (const n of nodes) fwd.set(n.id, []);
  for (const [from, ts] of out)
    for (const t of ts)
      if (!back.has(from + ">" + t)) {
        fwd.get(from)!.push(t);
        inn.get(t)!.push(from);
      }

  // 2. longest-path layering (forward edges form a DAG)
  const layer = new Map<string, number>();
  const indeg = new Map<string, number>();
  for (const n of nodes) indeg.set(n.id, inn.get(n.id)!.length);
  const queue = nodes.filter((n) => indeg.get(n.id) === 0).map((n) => n.id);
  // entry first so unreachable roots do not reorder it
  queue.sort((a, b) => (a === entry ? -1 : b === entry ? 1 : 0));
  for (const q of queue) layer.set(q, 0);
  for (let qi = 0; qi < queue.length; qi++) {
    const v = queue[qi];
    for (const t of fwd.get(v)!) {
      layer.set(t, Math.max(layer.get(t) ?? 0, layer.get(v)! + 1));
      indeg.set(t, indeg.get(t)! - 1);
      if (indeg.get(t) === 0) queue.push(t);
    }
  }

  const maxLayer = Math.max(0, ...layer.values());
  const rows: string[][] = Array.from({ length: maxLayer + 1 }, () => []);
  for (const n of nodes) rows[layer.get(n.id) ?? 0].push(n.id);

  // 2b. dummy nodes: a forward edge spanning k>1 layers becomes a chain of
  // k-1 dummies so ordering and x placement reserve a lane for it.
  const fwdPairs: [string, string][] = [];
  for (const [f, ts] of fwd) for (const t of ts) fwdPairs.push([f, t]);
  const dummy = new Set<string>();
  const chain = new Map<string, string[]>(); // "from>to" -> dummy ids
  for (const [from, ts] of [...fwd]) {
    const next: string[] = [];
    for (const t of ts) {
      const span = layer.get(t)! - layer.get(from)!;
      if (span <= 1) { next.push(t); continue; }
      const ids2: string[] = [];
      let prev = from;
      for (let k = 1; k < span; k++) {
        const d = "~" + from + ">" + t + "#" + k;
        ids2.push(d); dummy.add(d);
        fwd.set(d, []); inn.set(d, [prev]);
        rows[layer.get(from)! + k].push(d);
        if (k === 1) next.push(d); else fwd.get(prev)!.push(d);
        prev = d;
      }
      fwd.get(prev)!.push(t);
      // t's predecessor list: replace `from` by the last dummy
      const il = inn.get(t)!;
      il[il.indexOf(from)] = prev;
      chain.set(from + ">" + t, ids2);
    }
    fwd.set(from, next);
  }

  // 3. barycenter ordering, alternating down/up sweeps
  const idx = new Map<string, number>();
  const reindex = () => rows.forEach((r) => r.forEach((v, i) => idx.set(v, i)));
  reindex();
  const bary = (v: string, nb: Map<string, string[]>) => {
    const ns = nb.get(v)!;
    if (!ns.length) return idx.get(v)!;
    let s = 0;
    for (const u of ns) s += idx.get(u)!;
    return s / ns.length;
  };
  for (let pass = 0; pass < 4; pass++) {
    const down = pass % 2 === 0;
    const order = down
      ? rows.map((_, i) => i).slice(1)
      : rows.map((_, i) => i).slice(0, -1).reverse();
    for (const li of order) {
      const key = new Map(rows[li].map((v) => [v, bary(v, down ? inn : fwd)]));
      rows[li].sort((a, b) => key.get(a)! - key.get(b)! || idx.get(a)! - idx.get(b)!);
      rows[li].forEach((v, i) => idx.set(v, i));
    }
  }

  // 4. x placement (centers; dummies are narrow lanes)
  const wOf = (v: string) => (dummy.has(v) ? 6 : nodeW);
  const gapOf = (a2: string, b2: string) =>
    (wOf(a2) + wOf(b2)) / 2 + (dummy.has(a2) || dummy.has(b2) ? 6 : gapX);
  const x = new Map<string, number>();
  for (const r of rows) {
    let acc = 0;
    r.forEach((v, i) => {
      if (i) acc += gapOf(r[i - 1], v);
      x.set(v, acc);
    });
  }
  const settle = (r: string[], nb: Map<string, string[]>) => {
    const want = r.map((v) => {
      const ns = nb.get(v)!;
      if (!ns.length) return x.get(v)!;
      return ns.reduce((s2, u) => s2 + x.get(u)!, 0) / ns.length;
    });
    // least-squares positions with minimum spacing: with offset_i the sum
    // of required gaps before node i, y_i = want_i - offset_i must be
    // non-decreasing; pool-adjacent-violators gives the optimum without
    // the cascade a left-to-right push produces when order and want clash.
    const off: number[] = [0];
    for (let i = 1; i < r.length; i++) off.push(off[i - 1] + gapOf(r[i - 1], r[i]));
    const pools: { sum: number; n: number }[] = [];
    for (let i = 0; i < r.length; i++) {
      pools.push({ sum: want[i] - off[i], n: 1 });
      while (pools.length > 1) {
        const q = pools[pools.length - 1], p2 = pools[pools.length - 2];
        if (p2.sum / p2.n <= q.sum / q.n) break;
        pools.splice(pools.length - 2, 2, { sum: p2.sum + q.sum, n: p2.n + q.n });
      }
    }
    let i = 0;
    for (const pl of pools)
      for (let k = 0; k < pl.n; k++, i++) x.set(r[i], pl.sum / pl.n + off[i]);
  };
  for (let pass = 0; pass < 3; pass++) {
    for (let li = 1; li < rows.length; li++) settle(rows[li], inn);
    for (let li = rows.length - 2; li >= 0; li--) settle(rows[li], fwd);
  }
  for (const r of rows)
    for (let i = 1; i < r.length; i++)
      x.set(r[i], Math.max(x.get(r[i])!, x.get(r[i - 1])! + gapOf(r[i - 1], r[i])));
  const minX = Math.min(...[...x.keys()].map((v) => x.get(v)! - wOf(v) / 2), 0);
  const hById = new Map(nodes.map((n) => [n.id, n.h]));
  const pos: LayoutResult["pos"] = new Map();
  const rowY: number[] = [];
  const rowH: number[] = [];
  let y = 0;
  let width = nodeW;
  rows.forEach((r, li) => {
    let rh = 0;
    for (const v of r) {
      if (dummy.has(v)) continue;
      const px = x.get(v)! - nodeW / 2 - minX;
      pos.set(v, { x: px, y, layer: li });
      width = Math.max(width, px + nodeW);
      rh = Math.max(rh, hById.get(v)!);
    }
    rowY.push(y); rowH.push(rh);
    y += rh + gapY;
  });
  // waypoints: each dummy contributes (cx, row top) and (cx, row bottom),
  // so every bend happens in a gap between rows, never inside a row band
  const routes: LayoutResult["routes"] = new Map();
  for (const [f, t] of fwdPairs) {
    const k = f + ">" + t;
    const lf = layer.get(f)!, lt = layer.get(t)!;
    const cf = pos.get(f)!.x + nodeW / 2, ct = pos.get(t)!.x + nodeW / 2;
    // leave straight down inside the source's own column to the row
    // bottom, enter straight down in the target's column from the row top
    const pts: { x: number; y: number }[] = [{ x: cf, y: rowY[lf] + rowH[lf] }];
    for (const d of chain.get(k) ?? []) {
      const li = rows.findIndex((r) => r.includes(d));
      const cx = x.get(d)! - minX;
      pts.push({ x: cx, y: rowY[li] }, { x: cx, y: rowY[li] + rowH[li] });
    }
    pts.push({ x: ct, y: rowY[lt] });
    routes.set(k, pts);
  }
  for (const pts of routes.values()) for (const q of pts) width = Math.max(width, q.x + 8);
  return { pos, back, routes, width, height: Math.max(0, y - gapY) };
}

// SVG path and samples for an edge: start point, optional waypoints, end
// point. Cubic segments with vertical tangents; shared by the renderer and
// the geometry test so what is tested is what is drawn.
export function edgePoints(
  a: { x: number; y: number }, b: { x: number; y: number },
  via: { x: number; y: number }[] = []
) { return [a, ...via, b]; }

export function edgeSvgPath(pts: { x: number; y: number }[]): string {
  let d = `M ${pts[0].x} ${pts[0].y}`;
  for (let i = 1; i < pts.length; i++) {
    const p = pts[i - 1], q = pts[i], m = (p.y + q.y) / 2;
    d += ` C ${p.x} ${m}, ${q.x} ${m}, ${q.x} ${q.y}`;
  }
  return d;
}

export function edgeSamples(pts: { x: number; y: number }[], per = 24) {
  const out: { x: number; y: number }[] = [];
  for (let i = 1; i < pts.length; i++) {
    const p = pts[i - 1], q = pts[i], m = (p.y + q.y) / 2;
    for (let k = 0; k <= per; k++) {
      const t = k / per, u = 1 - t;
      out.push({
        x: u * u * u * p.x + 3 * u * u * t * p.x + 3 * u * t * t * q.x + t * t * t * q.x,
        y: u * u * u * p.y + 3 * u * u * t * m + 3 * u * t * t * m + t * t * t * q.y,
      });
    }
  }
  return out;
}

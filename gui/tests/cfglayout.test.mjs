// Run: npm run test:layout
import test from "node:test";
import assert from "node:assert/strict";
import { layoutCfg } from "../.test-build/cfglayout.js";

const W = 100, GX = 20, GY = 30;
const mk = (ids) => ids.map((id) => ({ id, h: 40 }));
const E = (...p) => p.map(([from, to]) => ({ from, to }));

function noOverlap(r) {
  const byRow = new Map();
  for (const [id, p] of r.pos) {
    if (!byRow.has(p.y)) byRow.set(p.y, []);
    byRow.get(p.y).push(p.x);
  }
  for (const xs of byRow.values()) {
    xs.sort((a, b) => a - b);
    for (let i = 1; i < xs.length; i++) assert.ok(xs[i] - xs[i - 1] >= W + GX - 1e-6);
  }
}

test("diamond: entry above arms, join below, join centered", () => {
  const r = layoutCfg(mk(["a", "b", "c", "d"]), E(["a","b"],["a","c"],["b","d"],["c","d"]), "a", W, GX, GY);
  const p = (i) => r.pos.get(i);
  assert.ok(p("a").y < p("b").y && p("b").y === p("c").y && p("b").y < p("d").y);
  noOverlap(r);
  const mid = (p("b").x + p("c").x) / 2;
  assert.ok(Math.abs(p("a").x - mid) < 1 && Math.abs(p("d").x - mid) < 1);
});

test("loop: back edge detected, not used for layering", () => {
  const r = layoutCfg(mk(["a", "b", "c"]), E(["a","b"],["b","c"],["c","b"]), "a", W, GX, GY);
  assert.deepEqual([...r.back], ["c>b"]);
  assert.ok(r.pos.get("a").y < r.pos.get("b").y && r.pos.get("b").y < r.pos.get("c").y);
});

test("self loop and unreachable node do not crash", () => {
  const r = layoutCfg(mk(["a", "b", "z"]), E(["a","b"],["b","b"]), "a", W, GX, GY);
  assert.ok(r.back.has("b>b"));
  assert.equal(r.pos.size, 3);
  noOverlap(r);
});

test("5000-block chain with a back edge does not overflow the stack", () => {
  const ids = Array.from({ length: 5000 }, (_, i) => "n" + i);
  const ed = ids.slice(1).map((id, i) => ({ from: ids[i], to: id }));
  ed.push({ from: "n4999", to: "n0" });
  const r = layoutCfg(mk(ids), ed, "n0", W, GX, GY);
  assert.equal(r.pos.size, 5000);
  assert.ok(r.back.has("n4999>n0"));
});

test("switch fan-out: wide row has no overlaps and children sit under parent span", () => {
  const kids = ["k1","k2","k3","k4","k5","k6"];
  const r = layoutCfg(mk(["s", ...kids, "j"]),
    E(...kids.map((k) => ["s", k]), ...kids.map((k) => [k, "j"])), "s", W, GX, GY);
  noOverlap(r);
  const xs = kids.map((k) => r.pos.get(k).x);
  const s = r.pos.get("s").x;
  assert.ok(Math.min(...xs) <= s && s <= Math.max(...xs));
});

test("crossing reduction: input order d,e would cross, layout uncrosses", () => {
  // row1 = b,c (a->b, a->c); row2 listed as d,e but b->e and c->d
  const r = layoutCfg(mk(["a","b","c","d","e"]), E(["a","b"],["a","c"],["b","e"],["c","d"]), "a", W, GX, GY);
  const x = (i) => r.pos.get(i).x;
  assert.equal(x("b") < x("c"), x("e") < x("d"));
});

test("deterministic", () => {
  const args = [mk(["a","b","c","d","e"]), E(["a","b"],["a","c"],["b","e"],["c","d"]), "a", W, GX, GY];
  assert.deepEqual([...layoutCfg(...args).pos], [...layoutCfg(...args).pos]);
});

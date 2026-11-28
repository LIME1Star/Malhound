import test from "node:test";
import assert from "node:assert/strict";
import { buildCallGraph, rollup, neighbourhood } from "../.test-build/callgraph.js";

const fns = [{ va: "F1", blocks: ["a1", "a2"] }, { va: "F2", blocks: ["b1"] }, { va: "F3", blocks: ["c1"] }, { va: "F4", blocks: ["d1"] }];
const edges = [
  { from: "a1", to: "F2", type: "call" }, { from: "a2", to: "F2", type: "call" },
  { from: "b1", to: "F3", type: "call" }, { from: "c1", to: "F4", type: "call" },
  { from: "a1", to: "0x-1", type: "call" },   // register call: no edge
  { from: "a1", to: "a2", type: "jump" },     // not a call
  { from: "d1", to: "F1", type: "call" },     // cycle F4 -> F1
];
test("call graph: dedupes, ignores non-calls, counts unresolved instead of inventing edges", () => {
  const g = buildCallGraph(fns, edges);
  assert.deepEqual(g.callees.get("F1"), ["F2"]);
  assert.equal(g.unresolved.get("F1"), 1);
  assert.deepEqual(g.callers.get("F2"), ["F1"]);
});
test("rollup: behavior comes from the callee that has it, nearest depth, not the caller's own", () => {
  const g = buildCallGraph(fns, edges);
  const sems = { F3: { summary: "", categories: ["network"], confidence: "observed", apis: { network: ["connect"] } },
                 F4: { summary: "", categories: ["file"], confidence: "observed", apis: { file: ["CreateFileW"] } },
                 F1: { summary: "", categories: ["file"], confidence: "observed", apis: { file: ["fopen"] } } };
  const r = rollup(g, sems, "F1");
  assert.deepEqual(r.map((x) => [x.cat, x.from, x.depth]), [["network", "F3", 2]]); // file is F1's own; cycle safe
});
test("neighbourhood is capped and reports what it hides", () => {
  const big = [{ va: "R", blocks: ["r"] }], be = [];
  for (let i = 0; i < 40; i++) { big.push({ va: "C" + i, blocks: ["c" + i] }); be.push({ from: "r", to: "C" + i, type: "call" }); }
  const g = buildCallGraph(big, be);
  const n = neighbourhood(g, "R", 2, 24);
  assert.equal(n.nodes.length, 24);
  assert.equal(n.hiddenCallees, 17);
});

import { apiLeaves } from "../.test-build/callgraph.js";
test("apiLeaves is bounded and counts what it hides", () => {
  const sems = {
    a: { apis: { file: ["fopen", "fread", "fwrite", "fclose"], network: ["send"] } },
    b: { apis: { memory: ["memcpy"] } },
    c: {},
  };
  const r = apiLeaves(["a", "b", "c"], sems, 3, 12);
  assert.equal(r.leaves.length, 4); // 3 for a, 1 for b
  assert.equal(r.hidden, 2);        // a's 4th file api and network api
  assert.ok(r.leaves.every((l) => l.from !== "c"));
  const t = apiLeaves(["a", "b"], sems, 3, 2);
  assert.equal(t.leaves.length, 2);
  assert.equal(t.hidden, 4);
});

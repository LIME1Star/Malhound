import test from "node:test";
import assert from "node:assert/strict";
import { buildView } from "../.test-build/graphgroup.js";

const N = (id, kind = "plain", title = id) => ({ id, kind, title, confidence: "inferred", ninstr: 2 });
const E = (from, to, type = "jump") => ({ from, to, type });

test("straight chains merge, the best title wins, entry is never absorbed", () => {
  const v = buildView([N("a", "entry"), N("b"), N("c", "behavior", "File: opens"), N("d", "exit")],
    [E("a", "b"), E("b", "c"), E("c", "d")], "a");
  assert.equal(v.mode, "full");
  assert.equal(v.nodes.length, 1);
  assert.deepEqual(v.nodes[0].members, ["a", "b", "c", "d"]);
  assert.equal(v.nodes[0].title, "File: opens");
  assert.equal(v.nodes[0].ninstr, 8);
});
test("a diamond keeps its branches (no merge across a branch or a join)", () => {
  const v = buildView([N("a", "decision"), N("b"), N("c"), N("d", "exit")],
    [E("a", "b", "cond_true"), E("a", "c", "cond_false"), E("b", "d"), E("c", "d")], "a");
  assert.equal(v.nodes.length, 4);
  assert.equal(v.edges.length, 4);
});
test("loops: self loop and back edge are not chain-merged away", () => {
  const v = buildView([N("a", "entry"), N("b", "loop"), N("c")],
    [E("a", "b"), E("b", "c", "cond_true"), E("c", "b"), E("b", "b", "cond_false")], "a");
  assert.ok(v.nodes.some((n) => n.members.includes("b")));
  assert.ok(v.edges.some((e) => e.from === "b" && e.to === "b"));
});
test("big function opens as an overview with hidden blocks counted", () => {
  // 40 decisions in a ladder with a side leaf each, behavior near the end
  const nodes = [N("e0", "entry")], edges = [];
  for (let i = 0; i < 40; i++) {
    nodes.push(N("d" + i, "decision"), N("l" + i, "plain"));
    edges.push(E(i ? "d" + (i - 1) : "e0", "d" + i, "cond_true"), E("d" + i, "l" + i, "cond_false"));
  }
  nodes.push(N("b", "behavior", "Network: connects"), N("x", "exit"));
  edges.push(E("d39", "b", "cond_true"), E("b", "x"));
  const v = buildView(nodes, edges, "e0");
  assert.equal(v.mode, "overview");
  assert.ok(v.nodes.length <= 15);
  assert.ok(v.nodes.some((n) => n.title === "Network: connects"));
  assert.ok(v.hiddenBlocks > 40);
  assert.equal(v.nodes.length + v.hiddenBlocks, v.totalBlocks - v.nodes.reduce((s, n) => s + n.members.length - 1, 0));
  // contracted edge from entry to the behavior carries the hidden count
  const e = v.edges.find((q) => q.from === "e0" && q.to === "b");
  assert.ok(e && e.hidden >= 39);
});
test("cap is reported when more interesting nodes exist than fit", () => {
  const nodes = [N("e0", "entry")], edges = [];
  for (let i = 0; i < 30; i++) {
    nodes.push(N("b" + i, "behavior", "B" + i));
    edges.push(E(i ? "j" + (i - 1) : "e0", "b" + i, "cond_true"));
    nodes.push(N("j" + i, "decision"));
    edges.push(E("b" + i, "j" + i, "jump"), E("e0", "j" + i, "cond_false"));
  }
  const v = buildView(nodes, edges, "e0", 25, 15);
  assert.equal(v.nodes.length, 15);
  assert.ok(v.omittedInteresting > 0);
});

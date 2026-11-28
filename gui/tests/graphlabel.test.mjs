import test from "node:test";
import assert from "node:assert/strict";
import { wrapTitle, nodeColor, evidenceLines } from "../.test-build/graphlabel.js";

test("wrapTitle wraps on words and truncates with an ellipsis", () => {
  assert.deepEqual(wrapTitle("File: opens or creates a file or device", 20, 2),
    ["File: opens or", "creates a file or…"]);
  assert.deepEqual(wrapTitle("Return to caller", 30, 2), ["Return to caller"]);
  assert.equal(wrapTitle("a".repeat(50), 10, 2)[0].length, 10);
});
test("nodeColor uses the first mapped category only", () => {
  assert.equal(nodeColor({ behaviors: [{ category: null }, { category: "file" }] }), "#e2b04a");
  assert.equal(nodeColor({ behaviors: [] }), null);
  assert.equal(nodeColor(undefined), null);
});
test("evidenceLines never invents evidence", () => {
  assert.match(evidenceLines(undefined)[0], /unavailable/);
  const s = { confidence: "unknown", behaviors: [] };
  assert.match(evidenceLines(s)[0], /unknown on purpose/);
  const t = { confidence: "observed", behaviors: [
    { api: "CreateFileW", dll: "KERNEL32.dll", category: "file",
      meaning: "opens or creates a file", call_va: "0x401000" }] };
  assert.equal(evidenceLines(t)[0],
    "KERNEL32.dll!CreateFileW at 0x401000: opens or creates a file");
});

import { readingGuide } from "../.test-build/graphlabel.js";
test("readingGuide counts only labelled kinds and says so when none", () => {
  const sems = { a: { kind: "entry" }, b: { kind: "exit" }, c: { kind: "exit" }, d: { kind: "loop" }, e: { kind: "behavior" } };
  const g = readingGuide(["a", "b", "c", "d", "e"], sems, "0x1", 2);
  assert.match(g[1], /^2 blocks return to/);
  assert.match(g[2], /^1 block closes a loop/);
  assert.match(g[3], /^1 block calls a Windows API/);
  assert.match(g[4], /^2 calls go through a register/);
  const h = readingGuide(["a"], { a: { kind: "plain" } }, "0x1", 0);
  assert.match(h[1], /No block returns/);
  assert.match(h[2], /No block calls an API/);
  assert.equal(h.length, 3);
});

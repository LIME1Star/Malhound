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

// Run: npm run test:timeline
import test from "node:test";
import assert from "node:assert/strict";
import { summarizeArgs, parseArgs, categoryCounts, filterEvents, relTime } from "../.test-build/timeline.js";

const ev = (category, operation, args, status = "collected") => ({ ts: 1, category, operation, args: JSON.stringify(args), status });

test("summary comes from real arg keys, in priority order", () => {
  assert.equal(summarizeArgs(JSON.stringify({ ip: "1.2.3.4", port: 443, family: "ipv4" })), "ip=1.2.3.4  port=443");
  assert.equal(summarizeArgs(JSON.stringify({ path: "C:\\x.dll" })), "path=C:\\x.dll");
});

test("unknown keys fall back to key=value, notes are not summary", () => {
  assert.equal(summarizeArgs(JSON.stringify({ attached: 8, note: "n" })), "attached=8");
});

test("bad or empty args never throw and invent nothing", () => {
  assert.equal(summarizeArgs(null), "");
  assert.equal(summarizeArgs("{"), "raw={");
  assert.deepEqual(parseArgs("[1]"), { value: [1] });
});

test("long summaries are truncated with an ellipsis", () => {
  const s = summarizeArgs(JSON.stringify({ cmdline: "x".repeat(300) }), 50);
  assert.equal(s.length, 50);
  assert.ok(s.endsWith("…"));
});

test("category counts sorted by count then name", () => {
  const e = [ev("file", "a", {}), ev("net", "b", {}), ev("file", "c", {})];
  assert.deepEqual(categoryCounts(e), [["file", 2], ["net", 1]]);
});

test("filters: category set, keyword over op/args, problems only", () => {
  const e = [ev("file", "CreateFileW", { path: "evil.dll" }), ev("network", "connect", { ip: "9.9.9.9" }, "partial"), ev("file", "WriteFile", { bytes: 5 })];
  assert.equal(filterEvents(e, new Set(["file"]), "", false).length, 2);
  assert.equal(filterEvents(e, new Set(), "evil", false).length, 1);
  assert.equal(filterEvents(e, new Set(), "", true).length, 1);
  assert.equal(filterEvents(e, new Set(["network"]), "evil", false).length, 0);
});

test("relative time", () => {
  assert.equal(relTime(10.25, 10), "+250ms");
  assert.equal(relTime(12.5, 10), "+2.50s");
  assert.equal(relTime(9, 10), "+0ms");
});

import test from "node:test";
import assert from "node:assert/strict";
import { coverageModel } from "../.test-build/reachability.js";

const elfSummary = {
  coverage: {
    reached_bytes: 371,
    executable_bytes: 371,
    reached_fraction: 1,
    note: "Linear sweep: bytes decoded as instructions in executable sections.",
  },
  reachability: {
    mode: "direct_edges",
    roots: ["0x1060"],
    reached_blocks: 6,
    decoded_blocks: 39,
    reached_instruction_bytes: 82,
    decoded_instruction_bytes: 371,
    frontier_unresolved_blocks: 1,
    from_declared_functions: {
      reached_blocks: 29,
      decoded_blocks: 39,
      reached_instruction_bytes: 308,
      decoded_instruction_bytes: 371,
      frontier_unresolved_blocks: 6,
    },
  },
};

test("decoded and reached are separate numbers", () => {
  const m = coverageModel(elfSummary);
  assert.ok(m.decoded);
  assert.ok(m.reached);
  assert.match(m.decoded.value, /^371 \/ 371 executable bytes/);
  assert.match(m.reached.value, /^82 \/ 371 decoded instruction bytes/);
  assert.match(m.reached.value, /6 \/ 39 blocks/);
  assert.notEqual(m.decoded.value, m.reached.value);
  assert.ok(!m.reached.value.includes("371 / 371"));
});

test("reached detail says undecided, not undecoded", () => {
  const m = coverageModel(elfSummary);
  assert.match(m.reached.detail, /undecided/);
  assert.match(m.reached.detail, /may still\s+decode/i);
  assert.ok(!/neither reached nor decoded/i.test(m.reached.detail));
  assert.equal(m.reached.tone, "warn");
});

test("function-rooted measure is its own line", () => {
  const m = coverageModel(elfSummary);
  assert.ok(m.functions);
  assert.match(m.functions.value, /^308 \/ 371/);
  assert.match(m.functions.detail, /not reachability from the program entry point/);
});

test("null reachability is not applicable, never zero", () => {
  const m = coverageModel({ coverage: { reached_bytes: 40, executable_bytes: 40 }, reachability: null });
  assert.equal(m.reached.value, "not applicable");
  assert.ok(!m.reached.value.includes("0 /"));
});

test("absent reachability is unknown", () => {
  const m = coverageModel({ coverage: { reached_bytes: 40, executable_bytes: 40 } });
  assert.equal(m.reached.value, "unknown");
});

test("no entry point mode is not applicable with its reason", () => {
  const m = coverageModel({
    coverage: { reached_bytes: 8, executable_bytes: 8 },
    reachability: { mode: "not_applicable", reason: "the ELF declares no entry point", reached_instruction_bytes: null },
  });
  assert.equal(m.reached.value, "not applicable");
  assert.match(m.reached.detail, /no entry point/);
});

test("missing coverage still reports reached", () => {
  const m = coverageModel({ reachability: elfSummary.reachability });
  assert.equal(m.decoded, null);
  assert.match(m.reached.value, /^82 \/ 371/);
});

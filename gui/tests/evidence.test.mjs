import test from "node:test";
import assert from "node:assert/strict";
import { hypothesisBadge, confidenceBadge, STATE_LABEL } from "../.test-build/lib/evidence.js";

// The pack ships six badges; the app has two vocabularies. These tests pin
// the mapping so a new state can never quietly borrow another state's badge.

test("the three hypothesis states the pack covers map one to one", () => {
  for (const s of ["proposed", "confirmed", "rejected"]) {
    const b = hypothesisBadge(s);
    assert.equal(b.badge, s);
    assert.equal(b.label, s);
    assert.equal(b.mapped, false);
  }
});

test("needs_investigation has no badge of its own and is mapped, not guessed", () => {
  const b = hypothesisBadge("needs_investigation");
  // It is not a candidate explanation, so it must not wear the proposed badge.
  assert.notEqual(b.badge, "proposed");
  assert.equal(b.badge, "unknown");
  assert.equal(b.mapped, true);
  // The analyst still reads the state the orchestrator recorded.
  assert.equal(b.label, "needs investigation");
});

test("an unrecognised state is never dressed up as a known one", () => {
  const b = hypothesisBadge("superseded");
  assert.equal(b.badge, "unknown");
  assert.equal(b.mapped, true);
  assert.equal(b.label, "superseded");
  const c = hypothesisBadge("two_words");
  assert.equal(c.label, "two words");
});

test("graph confidence passes the pack's three states through unchanged", () => {
  for (const s of ["observed", "inferred", "unknown"]) {
    assert.equal(confidenceBadge(s), s);
  }
});

test("an unknown confidence string degrades to unknown, not to a stronger claim", () => {
  assert.equal(confidenceBadge(""), "unknown");
  assert.equal(confidenceBadge("certain"), "unknown");
  assert.equal(confidenceBadge("Observed"), "unknown");
});

test("every badge has a label", () => {
  for (const [state, label] of Object.entries(STATE_LABEL)) {
    assert.ok(label && label.length > 2, state);
  }
});

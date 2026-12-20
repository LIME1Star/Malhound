// How the app's own evidence vocabulary lands on the pack's six badges.
// Pure and DOM-free so the mapping can be unit-tested (tests/evidence.test.mjs).
//
// The app carries two different state vocabularies, and they are not the
// same list:
//
//   graph confidence  observed | inferred | unknown   (graphlabel.ts, graphsem.py)
//   hypothesis state  proposed | confirmed | rejected | needs_investigation
//                                                      (orchestrator/malhound/db.py)
//
// The pack ships six badges: observed, inferred, unknown, proposed,
// confirmed, rejected. Everything above has a home except
// `needs_investigation`, which is mapped explicitly below rather than being
// allowed to fall through to another state's badge.
import type { EvidenceState } from "../generated/visual-assets";

export const STATE_LABEL: Record<EvidenceState, string> = {
  observed: "observed",
  inferred: "inferred",
  unknown: "unknown",
  proposed: "proposed",
  confirmed: "confirmed",
  rejected: "rejected",
};

export interface BadgeChoice {
  badge: EvidenceState;
  label: string;
  // True when the pack has no badge for this state and it was mapped onto
  // the nearest available one. The label always keeps the app's own wording.
  mapped: boolean;
}

const HYPOTHESIS: Record<string, BadgeChoice> = {
  proposed: { badge: "proposed", label: "proposed", mapped: false },
  confirmed: { badge: "confirmed", label: "confirmed", mapped: false },
  rejected: { badge: "rejected", label: "rejected", mapped: false },
  // No badge in the pack. A hypothesis that still needs investigation is a
  // claim that is not established, so it takes the `unknown` channel (faint
  // dotted box, empty ring) and keeps its own label. Before this it rendered
  // as PROPOSED, which claimed a candidate explanation existed.
  needs_investigation: {
    badge: "unknown",
    label: "needs investigation",
    mapped: true,
  },
};

export function hypothesisBadge(state: string): BadgeChoice {
  const hit = HYPOTHESIS[state];
  if (hit) return hit;
  // An unrecognised state is never dressed up as one we know.
  return {
    badge: "unknown",
    label: state.replace(/_/g, " "),
    mapped: true,
  };
}

// Graph confidence is the pack's own three-state set; anything else is
// reported as unknown rather than quietly promoted.
export function confidenceBadge(confidence: string): EvidenceState {
  return confidence === "observed" ||
    confidence === "inferred" ||
    confidence === "unknown"
    ? confidence
    : "unknown";
}

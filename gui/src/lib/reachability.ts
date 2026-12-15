// Display model for the Control Flow summary.
//
// Two different measures exist and must never be shown as one number:
//   decoded  - bytes the linear sweep turned into instructions. This is not
//              reachability and counts data embedded in code as decoded.
//   reached  - bytes inside blocks reachable over direct edges from a root
//              (the declared entry point, and separately the file's own
//              declared function entry points). Blocks behind an unresolved
//              branch are on the frontier: their reachability is undecided,
//              which is not the same as unreachable.
// A missing or null reachability object is reported as unknown or not
// applicable rather than defaulted to zero.

export type ReachLine = {
  label: string;
  value: string;
  detail: string;
  tone: "ok" | "warn" | "muted";
};

export type CoverageModel = {
  // true when the summary is not the ELF linear-sweep summary: those views
  // keep their existing single coverage line and get no reachability rows.
  legacy: boolean;
  legacyLine: string;
  legacyNote: string;
  decoded: ReachLine | null;
  reached: ReachLine | null;
  functions: ReachLine | null;
};

function pct(part: number, whole: number): string {
  if (!whole) return "0%";
  return `${Math.round((part / whole) * 1000) / 10}%`;
}

export function coverageModel(summary: any): CoverageModel {
  const s = summary ?? {};
  const cov = s.coverage ?? {};
  const decodedBytes = cov.reached_bytes ?? cov.decoded_bytes;
  const executable = cov.executable_bytes ?? cov.total_bytes;

  // Only the ELF linear-sweep summary carries the decoded/reached split.
  // Anything else (the PE recursive-descent summary has no coverage_mode and
  // no reachability field) keeps its own wording untouched.
  const isElfSweep =
    s.coverage_mode === "linear_sweep" ||
    Object.prototype.hasOwnProperty.call(s, "reachability");

  if (!isElfSweep) {
    return {
      legacy: true,
      legacyLine:
        `reached ${decodedBytes ?? 0} / ${executable ?? 0} executable bytes (` +
        `${pct(decodedBytes ?? 0, executable ?? 0)})`,
      legacyNote: cov.note ?? "",
      decoded: null,
      reached: null,
      functions: null,
    };
  }

  const decoded: ReachLine | null =
    decodedBytes == null && executable == null
      ? null
      : {
          label: "decoded (linear sweep)",
          value: `${decodedBytes ?? 0} / ${executable ?? 0} executable bytes (${pct(
            decodedBytes ?? 0,
            executable ?? 0,
          )})`,
          detail:
            "Bytes the linear sweep decoded as instructions. This is not " +
            "reachability: data embedded in code is counted here too.",
          tone: "muted",
        };

  const hasField = Object.prototype.hasOwnProperty.call(s, "reachability");
  const r = s.reachability;

  let reached: ReachLine | null;
  if (!hasField) {
    reached = {
      label: "reached (direct edges)",
      value: "unknown",
      detail: "This build recorded no reachability result for this file.",
      tone: "muted",
    };
  } else if (r == null) {
    reached = {
      label: "reached (direct edges)",
      value: "not applicable",
      detail: "No reachability pass runs for this file type.",
      tone: "muted",
    };
  } else if (r.mode === "not_applicable") {
    reached = {
      label: "reached (direct edges)",
      value: "not applicable",
      detail: r.reason || "No root to walk from.",
      tone: "muted",
    };
  } else if (r.reached_instruction_bytes == null) {
    reached = {
      label: "reached (direct edges)",
      value: "unknown",
      detail: r.reason || "Reachability was not measured for this file.",
      tone: "muted",
    };
  } else {
    const roots = (r.roots ?? []).join(", ");
    const frontier = r.frontier_unresolved_blocks ?? 0;
    const detail =
      `Blocks reachable over direct edges from the declared entry point` +
      (roots ? ` (${roots})` : "") +
      `. ${frontier} reached block(s) end in an unresolved branch or call: ` +
      "reachability past them is undecided, and the linear sweep may still " +
      "decode bytes there.";
    reached = {
      label: "reached (direct edges)",
      value:
        `${r.reached_instruction_bytes} / ${r.decoded_instruction_bytes ?? 0} ` +
        `decoded instruction bytes (${pct(
          r.reached_instruction_bytes,
          r.decoded_instruction_bytes ?? 0,
        )}), ${r.reached_blocks ?? 0} / ${r.decoded_blocks ?? 0} blocks`,
      detail,
      tone: frontier ? "warn" : "ok",
    };
  }

  const fn = r && r.from_declared_functions;
  const functions: ReachLine | null =
    fn && fn.reached_instruction_bytes != null
      ? {
          label: "reached (declared function roots)",
          value:
            `${fn.reached_instruction_bytes} / ${fn.decoded_instruction_bytes ?? 0} ` +
            `decoded instruction bytes (${pct(
              fn.reached_instruction_bytes,
              fn.decoded_instruction_bytes ?? 0,
            )}), ${fn.reached_blocks ?? 0} / ${fn.decoded_blocks ?? 0} blocks`,
          detail:
            "A separate measure over the entry points the file declares for " +
            "its own functions. It is not reachability from the program " +
            "entry point and it does not follow unresolved branches.",
          tone: "muted",
        }
      : null;

  return { legacy: false, legacyLine: "", legacyNote: "", decoded, reached, functions };
}

// Plain-language labels for graph nodes (0.2.5 G1). Pure, DOM-free.
// The labels come from the orchestrator's `semantics` (graphsem.py); this
// file only formats them: wrapping, colours, evidence lines.

export interface BlockSem {
  title: string;
  kind: string;
  confidence: "observed" | "inferred" | "unknown";
  behaviors: {
    api: string; dll: string; category: string | null; meaning: string | null;
    call_va: string; confidence: string;
  }[];
}

export const CAT_COLOR: Record<string, string> = {
  file: "#e2b04a", network: "#e0605f", registry: "#b58be0",
  process: "#ef8a4a", memory: "#5ea2ef", crypto: "#d36fb0",
  antianalysis: "#e0605f", system: "#7a8fa6", ui: "#4ec97b",
  string: "#6fa8dc", time: "#9aa4b2", library: "#d3a040", sync: "#8fb6a2",
};

export function wrapTitle(t: string, maxChars: number, maxLines: number): string[] {
  const words = t.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let cur = "";
  for (const w of words) {
    const next = cur ? cur + " " + w : w;
    if (next.length <= maxChars) { cur = next; continue; }
    if (cur) lines.push(cur);
    cur = w.length > maxChars ? w.slice(0, maxChars - 1) + "…" : w;
  }
  if (cur) lines.push(cur);
  if (lines.length > maxLines) {
    const kept = lines.slice(0, maxLines);
    const last = kept[maxLines - 1];
    kept[maxLines - 1] = (last.length >= maxChars ? last.slice(0, maxChars - 1) : last) + "…";
    return kept;
  }
  return lines;
}

export function nodeColor(s: BlockSem | undefined): string | null {
  const c = s?.behaviors.find((b) => b.category)?.category;
  return c ? CAT_COLOR[c] ?? null : null;
}

export function evidenceLines(s: BlockSem | undefined): string[] {
  if (!s) return ["No label for this block (labels unavailable)."];
  const out: string[] = [];
  for (const b of s.behaviors) {
    out.push(
      `${b.dll}!${b.api} at ${b.call_va}` +
      (b.meaning ? `: ${b.meaning}` : ": no behavior recorded for this API")
    );
  }
  if (!out.length) {
    out.push(
      s.confidence === "unknown"
        ? "Could not be resolved statically; shown as unknown on purpose."
        : "Read from the shape of the graph (no API calls in this block)."
    );
  }
  return out;
}

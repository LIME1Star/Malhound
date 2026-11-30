// Pure helpers for the runtime timeline view (unit-tested under node).
// A runtime_events row has: ts, process, thread, category, operation,
// args (JSON text), result, source, status. There is no "summary" field;
// the view derives one from the real columns, never invents values.

export interface RtEvent {
  id?: number;
  ts: number;
  process?: string | null;
  category: string;
  operation: string;
  args?: string | null;
  result?: string | null;
  status?: string;
}

export function parseArgs(raw: string | null | undefined): Record<string, unknown> {
  if (!raw) return {};
  try {
    const v = JSON.parse(raw);
    return v && typeof v === "object" && !Array.isArray(v) ? v : { value: v };
  } catch {
    return { raw };
  }
}

// Argument keys worth showing inline, in priority order.
const KEYS = ["path", "image", "cmdline", "key", "name", "host", "ip", "port",
  "url", "bytes", "size", "address", "start_address", "guest_path"];

export function summarizeArgs(raw: string | null | undefined, max = 120): string {
  const a = parseArgs(raw);
  const parts: string[] = [];
  for (const k of KEYS) {
    const v = a[k];
    if (v === undefined || v === null || v === "") continue;
    parts.push(`${k}=${String(v)}`);
  }
  let s = parts.join("  ");
  if (!s && Object.keys(a).length)
    s = Object.entries(a)
      .filter(([k]) => k !== "note" && k !== "limitation")
      .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
      .join("  ");
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}

export function categoryCounts(events: RtEvent[]): [string, number][] {
  const m = new Map<string, number>();
  for (const e of events) m.set(e.category, (m.get(e.category) ?? 0) + 1);
  return [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
}

export function filterEvents(
  events: RtEvent[], cats: Set<string>, keyword: string, onlyProblems: boolean
): RtEvent[] {
  const kw = keyword.trim().toLowerCase();
  return events.filter((e) => {
    if (cats.size && !cats.has(e.category)) return false;
    if (onlyProblems && (e.status ?? "collected") === "collected") return false;
    if (kw) {
      const hay = `${e.operation} ${e.args ?? ""} ${e.result ?? ""} ${e.process ?? ""}`.toLowerCase();
      if (!hay.includes(kw)) return false;
    }
    return true;
  });
}

export function relTime(ts: number, t0: number): string {
  const d = Math.max(0, ts - t0);
  return d < 1 ? `+${Math.round(d * 1000)}ms` : `+${d.toFixed(2)}s`;
}

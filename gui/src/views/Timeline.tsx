import React, { useEffect, useMemo, useState } from "react";
import {
  RtEvent, categoryCounts, filterEvents, parseArgs, relTime, summarizeArgs,
} from "../lib/timeline";

const SHOW = 500;

// Runtime timeline for one run: category chips with counts, keyword
// filter, a "problems only" switch (partial/error events), relative
// time, derived one-line argument summary, expandable full args. When
// more events match than are shown, the count says so.
export function Timeline({
  run,
  events,
  focusEventId,
}: {
  run: number;
  events: RtEvent[];
  focusEventId?: number | null;
}) {
  const [cats, setCats] = useState<Set<string>>(new Set());
  const [kw, setKw] = useState("");
  const [problems, setProblems] = useState(false);
  const [open, setOpen] = useState<number | null>(null);

  const counts = useMemo(() => categoryCounts(events), [events]);
  const shown = useMemo(
    () => filterEvents(events, cats, kw, problems),
    [events, cats, kw, problems]
  );
  const t0 = events.length ? Math.min(...events.map((e) => e.ts)) : 0;
  const nProblems = events.filter(
    (e) => (e.status ?? "collected") !== "collected"
  ).length;

  const toggle = (c: string) => {
    const n = new Set(cats);
    n.has(c) ? n.delete(c) : n.add(c);
    setCats(n);
  };

  // A clicked evidence row lands here: highlight and expand the event.
  const focusIdx = useMemo(
    () =>
      focusEventId == null
        ? null
        : shown.findIndex((e: any) => e.id === focusEventId),
    [shown, focusEventId]
  );
  useEffect(() => {
    if (focusIdx != null && focusIdx >= 0) setOpen(focusIdx);
  }, [focusIdx]);

  return (
    <div className="timeline">
      <h4>
        Timeline — run #{run}{" "}
        <span className="note">
          {events.length} event{events.length === 1 ? "" : "s"}
          {nProblems ? `, ${nProblems} partial/error` : ""}
        </span>
      </h4>
      {events.length === 0 ? (
        <div className="empty">
          No runtime events collected for this run. Collection only exists
          inside a verified VM with instrumentation attached; an empty
          timeline is reported, not padded.
        </div>
      ) : (
        <>
          <div className="tlbar">
            {counts.map(([c, n]) => (
              <button
                key={c}
                className={"tlchip" + (cats.has(c) ? " sel" : "")}
                onClick={() => toggle(c)}
              >
                {c} <span className="tln">{n}</span>
              </button>
            ))}
            <input
              className="tlkw"
              placeholder="filter operation / args…"
              value={kw}
              onChange={(e) => setKw(e.target.value)}
            />
            <label className="tlprob">
              <input
                type="checkbox"
                checked={problems}
                onChange={(e) => setProblems(e.target.checked)}
              />{" "}
              partial/error only
            </label>
          </div>
          <div className="tlhead mono">
            <span>time</span><span>category</span><span>operation</span>
            <span>arguments</span>
          </div>
          {shown.slice(0, SHOW).map((e, i) => (
            <React.Fragment key={i}>
              <div
                className={
                  "tlrow mono " +
                  (e.status ?? "collected") +
                  (focusIdx === i ? " focus" : "")
                }
                onClick={() => setOpen(open === i ? null : i)}
              >
                <span className="tlt">{relTime(e.ts, t0)}</span>
                <span className="evcat">{e.category}</span>
                <span className="tlop">
                  {e.operation}
                  {(e.status ?? "collected") !== "collected" && (
                    <span className={"tlst " + e.status}>{e.status}</span>
                  )}
                </span>
                <span className="tlargs">{summarizeArgs(e.args)}</span>
              </div>
              {open === i && (
                <pre className="tlfull mono">
                  {JSON.stringify(parseArgs(e.args), null, 2)}
                  {e.result ? `\nresult: ${e.result}` : ""}
                  {e.process ? `\nprocess: ${e.process}` : ""}
                </pre>
              )}
            </React.Fragment>
          ))}
          <div className="note">
            {shown.length === 0
              ? "No events match the filters."
              : shown.length > SHOW
              ? `Showing the first ${SHOW} of ${shown.length} matching events; narrow the filters to see the rest.`
              : `${shown.length} of ${events.length} events shown.`}
          </div>
        </>
      )}
    </div>
  );
}

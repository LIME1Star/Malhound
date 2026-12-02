import React, { useEffect, useState } from "react";
import { api } from "../lib/bridge";
import { Sample } from "../lib/types";

// Report Viewer: preview the investigation report rendered by the
// orchestrator, and export HTML/JSON. The HTML is generated server-side
// from stored findings only.

export function ReportWorkspace({
  sample,
  theme = "dark",
}: {
  sample: Sample | null;
  theme?: "light" | "dark";
}) {
  const [html, setHtml] = useState<string>("");
  const [dest, setDest] = useState("malhound-report");
  const [msg, setMsg] = useState("");
  const invId = sample?.investigation_id;

  const preview = () => {
    if (!invId) return;
    api
      .previewReport(invId)
      .then((r) => setHtml(r.html))
      .catch((e) => setMsg(String(e)));
  };
  useEffect(preview, [invId]);

  const doExport = (format: string) => {
    if (!invId) return;
    const path = `${dest}.${format === "json" ? "json" : "html"}`;
    api
      .registerUserPath(path)
      .catch(() => {})
      .then(() => api.exportReport(invId, path, format))
      .then((r: any) =>
        setMsg(`Exported ${format.toUpperCase()} to ${r?.path ?? path}`)
      )
      .catch((e) => setMsg(String(e)));
  };

  if (!sample)
    return (
      <div className="empty">
        Pick a sample; its investigation report appears here.
      </div>
    );

  return (
    <div className="repws">
      <div className="card repbar">
        <button className="act" onClick={preview}>
          Refresh preview
        </button>
        <input
          value={dest}
          onChange={(e) => setDest(e.target.value)}
          placeholder="export path (no extension)"
        />
        <button className="act" onClick={() => doExport("html")}>
          Export HTML
        </button>
        <button className="act" onClick={() => doExport("json")}>
          Export JSON
        </button>
        {msg && <span className="note">{msg}</span>}
      </div>
      <div className="repframe card">
        {html ? (
          <iframe title="report" srcDoc={
              // preview only: tag the document so the report's own CSS
              // switches palette. The exported file is unchanged.
              theme === "light"
                ? html.replace("<html>", '<html data-theme="light">')
                : html
            } sandbox="" />
        ) : (
          <div className="empty">Rendering report…</div>
        )}
      </div>
    </div>
  );
}

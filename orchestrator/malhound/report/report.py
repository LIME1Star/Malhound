"""HTML and JSON investigation reports (PRD section 14).

Both formats distinguish tool-generated observations from analyst-authored
conclusions, and list failed or unavailable analysis stages explicitly -
a stage that failed is reported as failed, never omitted.
"""
from __future__ import annotations

import html
import json
import time
from typing import Any

from ..db import Store

_STAGE_ORDER = ["structure", "imports", "exports", "strings", "entropy",
                "disasm", "dynamic", "correlation"]


def build_report_data(store: Store, inv_id: int) -> dict[str, Any]:
    inv = next((i for i in store.list_investigations() if i["id"] == inv_id),
               None)
    if not inv:
        raise KeyError(f"no investigation {inv_id}")
    samples = []
    for s in store.list_samples(inv_id):
        findings = store.findings_for(s["id"])
        stages_present = {f["stage"] for f in findings}
        failed_or_missing = []
        if s["analysis_status"] == "static_failed_not_pe":
            failed_or_missing.append(
                "static analysis: file is not a supported PE; deeper "
                "inspection was not attempted")
        for st in _STAGE_ORDER:
            if st not in stages_present and st != "dynamic":
                failed_or_missing.append(f"stage '{st}' has no results")
        runs = store.db.execute(
            "SELECT * FROM analysis_runs WHERE sample_id=? ORDER BY id",
            (s["id"],)).fetchall()
        if not runs:
            failed_or_missing.append(
                "dynamic analysis: never run; no runtime evidence exists")
        hypotheses = store.hypotheses_for(s["id"])
        annotations = store.annotations_for("sample", s["id"])
        samples.append({
            "identity": {k: s[k] for k in
                         ("sha256", "md5", "sha1", "size", "file_name",
                          "detected_type", "imported_at", "analysis_status")},
            "static_findings": findings,
            "runtime_runs": [dict(r) for r in runs],
            "hypotheses": hypotheses,
            "analyst_annotations": annotations,
            "failed_or_unavailable_stages": failed_or_missing,
        })
    return {
        "tool": "MALHOUND",
        "report_kind": "investigation",
        "generated_at": time.time(),
        "investigation": inv,
        "samples": samples,
        "provenance_note": (
            "Sections marked as findings, events and hypotheses are "
            "tool-generated observations and inferences. Sections marked "
            "analyst_annotations and hypotheses with state 'confirmed' or "
            "'rejected' reflect analyst-authored conclusions."),
    }


def export_json(store: Store, inv_id: int, dest: str) -> str:
    data = build_report_data(store, inv_id)
    with open(dest, "w") as f:
        json.dump(data, f, indent=1)
    return dest


_CSS = """
html{min-height:100%;background:#0d1117}
body{font-family:ui-monospace,Menlo,Consolas,monospace;background:#0d1117;
color:#c9d1d9;max-width:1100px;min-height:100%;margin:0 auto;padding:2rem 1rem}
h1,h2,h3{color:#e6edf3} .card{background:#161b22;border:1px solid #30363d;
border-radius:8px;padding:1rem;margin:1rem 0}
table{border-collapse:collapse;width:100%;table-layout:fixed}
td,th{border:1px solid #30363d;padding:.3rem .5rem;text-align:left;
font-size:.85rem;overflow-wrap:anywhere}
td code{word-break:break-all}
.analyst{border-left:4px solid #d29922;padding-left:.5rem}
.warn{color:#d29922}.bad{color:#f85149}.ok{color:#3fb950}
code{color:#79c0ff}
"""


def _esc(x: Any) -> str:
    return html.escape(str(x))


def render_html(store: Store, inv_id: int, dest: str) -> str:
    data = build_report_data(store, inv_id)
    p: list[str] = [
        "<!doctype html><html><head><meta charset='utf-8'>",
        f"<title>MALHOUND report - {_esc(data['investigation']['name'])}</title>",
        f"<style>{_CSS}</style></head><body>",
        f"<h1>MALHOUND investigation report</h1>",
        f"<div class='card'><h2>{_esc(data['investigation']['name'])}</h2>",
        f"<p>Generated {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(data['generated_at']))}"
        f" &middot; status: {_esc(data['investigation']['status'])}</p>",
        f"<p class='warn'>{_esc(data['provenance_note'])}</p></div>",
    ]
    for s in data["samples"]:
        i = s["identity"]
        p.append("<div class='card'><h2>Sample: " + _esc(i["file_name"]) + "</h2>")
        p.append("<table><tr><th>SHA-256</th><th>MD5</th><th>SHA-1</th>"
                 "<th>Size</th><th>Status</th></tr>")
        p.append(f"<tr><td><code>{_esc(i['sha256'])}</code></td>"
                 f"<td><code>{_esc(i['md5'])}</code></td>"
                 f"<td><code>{_esc(i['sha1'])}</code></td>"
                 f"<td>{i['size']}</td><td>{_esc(i['analysis_status'])}</td></tr></table>")

        if s["failed_or_unavailable_stages"]:
            p.append("<h3 class='warn'>Failed or unavailable stages</h3><ul>")
            for m in s["failed_or_unavailable_stages"]:
                p.append(f"<li class='warn'>{_esc(m)}</li>")
            p.append("</ul>")

        p.append("<h3>Static findings (tool-generated)</h3>")
        for f in s["static_findings"]:
            if f["kind"] == "pe_structure":
                d = f["data"]
                p.append(f"<p>Machine {_esc(d.get('machine'))}, "
                         f"{d.get('sections')} sections, "
                         f"{d.get('imports')} imported DLLs, "
                         f"{d.get('exports')} exports.</p>")
                if d.get("indicators"):
                    p.append("<ul>")
                    for ind in d["indicators"]:
                        p.append(f"<li>{_esc(ind.get('kind'))}: "
                                 f"{_esc(ind.get('reason'))} "
                                 f"<em>{_esc(ind.get('note',''))}</em></li>")
                    p.append("</ul>")
                if d.get("anomalies"):
                    p.append("<h4 class='bad'>Structural anomalies</h4><ul>")
                    for a in d["anomalies"]:
                        p.append(f"<li class='bad'>[{_esc(a['severity'])}] "
                                 f"{_esc(a['offset'])}: {_esc(a['message'])}</li>")
                    p.append("</ul>")

        if s["runtime_runs"]:
            p.append("<h3>Runtime runs (tool-generated)</h3><ul>")
            for r in s["runtime_runs"]:
                p.append(f"<li>run {r['id']} on {_esc(r['vm_profile'])}: "
                         f"{_esc(r['status'])}</li>")
            p.append("</ul>")

        if s["hypotheses"]:
            p.append("<h3>Behavioral hypotheses</h3>")
            for h in s["hypotheses"]:
                state_cls = {"confirmed": "ok", "rejected": "bad"}.get(
                    h["state"], "warn")
                p.append(f"<div class='card'><b>{_esc(h['kind'])}</b> "
                         f"<span class='{state_cls}'>[{_esc(h['state'])}]</span>"
                         f"<p>{_esc(h['explanation'])}</p>"
                         f"<p>Source: {_esc(h['source'])} &middot; "
                         f"confidence: {_esc(h['confidence'])} - "
                         f"{_esc(h['confidence_basis'])}</p>")
                if h["state"] in ("confirmed", "rejected"):
                    p.append("<p class='analyst'>Analyst-authored conclusion: "
                             f"this hypothesis was {_esc(h['state'])} by the "
                             "analyst.</p>")
                if h["evidence"]:
                    p.append("<ul>")
                    for e in h["evidence"]:
                        p.append(f"<li>({_esc(e['direction'])}, "
                                 f"{_esc(e['ref_type'])}) "
                                 f"{_esc(json.dumps(e['ref_detail'])[:200])}</li>")
                    p.append("</ul>")
                p.append("</div>")

        if s["analyst_annotations"]:
            p.append("<h3 class='analyst'>Analyst annotations</h3><ul>")
            for a in s["analyst_annotations"]:
                p.append(f"<li class='analyst'>{_esc(a['body'])}</li>")
            p.append("</ul>")
        p.append("</div>")
    p.append("</body></html>")
    with open(dest, "w") as f:
        f.write("\n".join(p))
    return dest

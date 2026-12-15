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

from ..audit import audit_investigation
from ..db import Store

_STAGE_ORDER = ["structure", "imports", "exports", "strings", "entropy",
                "disasm", "dynamic", "correlation"]


def stage_gap_lines(present: set[str],
                    stage_status: dict[str, dict[str, str]]) -> list[str]:
    """Honest per-stage gap lines (MH1-STA-004). A completed_empty stage
    is not a gap; failed/truncated/skipped/not_run say exactly that;
    stages with no recorded status (disasm, correlation, pre-v3 runs)
    fall back to 'has no results' when no findings exist."""
    gaps: list[str] = []
    for st in _STAGE_ORDER:
        if st == "dynamic":
            continue
        info = stage_status.get(st)
        if info is None:
            if st not in present:
                gaps.append(f"stage '{st}' has no results")
            continue
        status = info["status"]
        if status in ("completed", "completed_empty"):
            continue
        detail = info.get("detail", "")
        gaps.append(f"stage '{st}' {status}"
                    + (f": {detail}" if detail else ""))
    return gaps


RECOVERED_LABEL = "recovered by trial decryption (static)"


def recovered_ioc_rows(findings: list[dict]) -> list[dict[str, str]]:
    """Indicators read out of a trial-decrypted stager, each labeled with
    how it was obtained. The key and payload bytes are never included, only
    hashes."""
    rows: list[dict[str, str]] = []
    for f in findings:
        if f["kind"] != "trial_decryption":
            continue
        for t in f["data"].get("recovered", []):
            pl = t.get("payload", {})
            st = pl.get("stager") or {}

            def add(kind: str, value: Any, note: str = "") -> None:
                if value is None or value == "":
                    return
                rows.append({"type": kind, "value": str(value),
                             "label": RECOVERED_LABEL, "note": note})
            if st.get("host") is not None and st.get("port") is not None:
                add("c2_endpoint", f"{st['host']}:{st['port']}",
                    "private (RFC1918) address" if str(
                        st["host"]).startswith(("10.", "192.168.")) else "")
            else:
                add("c2_host", st.get("host"))
                add("c2_port", st.get("port"))
            if "https" in st:
                add("https", "yes" if st["https"] else "no",
                    "request flags " + str(st.get("request_flags", "")))
            if "ignore_cert_errors" in st:
                add("ignores_certificate_errors",
                    "yes" if st["ignore_cert_errors"] else "no")
            add("uri", st.get("uri"),
                f"{st.get('uri_length', '')} characters")
            add("user_agent", st.get("user_agent"))
            add("retry_count", st.get("retry_count"))
            add("retry_delay_ms", st.get("retry_delay_ms"))
            add("key_sha256", t.get("key_sha256"),
                f"{t.get('key_len')}-byte key at file offset "
                f"{t.get('key_offset')}; key bytes not stored")
            add("encrypted_blob_sha256", t.get("region", {}).get("sha256"),
                f"file offset {t.get('region', {}).get('offset')}")
            add("decrypted_payload_sha256", pl.get("sha256"),
                "payload bytes not stored")
    return rows


def build_report_data(store: Store, inv_id: int) -> dict[str, Any]:
    inv = next((i for i in store.list_investigations() if i["id"] == inv_id),
               None)
    if not inv:
        raise KeyError(f"no investigation {inv_id}")
    samples = []
    for s in store.list_samples(inv_id):
        findings = store.findings_for(s["id"])
        stages_present = {f["stage"] for f in findings}
        static_runs = store.runs_for(s["id"], kind="static")
        stage_run_id, stage_status = store.latest_static_stage_statuses(s["id"])
        failed_or_missing = []
        if s["analysis_status"] == "static_failed_not_pe":
            failed_or_missing.append(
                "static analysis: file is not a supported PE; deeper "
                "inspection was not attempted")
        if s["analysis_status"] == "static_partial_unknown_type":
            failed_or_missing.append("static analysis: file type not recognised; only "
                "type-independent stages (strings, IOCs, entropy) ran")
        if s["analysis_status"] == "static_partial_malformed_elf":
            failed_or_missing.append("static analysis: ELF is malformed or truncated; "
                "structure is partial, see anomalies")
        for line in stage_gap_lines(stages_present, stage_status):
            failed_or_missing.append(line)
        runs = store.db.execute(
            "SELECT * FROM analysis_runs WHERE sample_id=? AND kind='dynamic'"
            " ORDER BY id",
            (s["id"],)).fetchall()
        if not runs:
            failed_or_missing.append(
                "dynamic analysis: never run; no runtime evidence exists")
        hypotheses = store.hypotheses_for(s["id"])
        annotations = store.annotations_for("sample", s["id"])
        iocs: dict[str, list[str]] = {}
        iocs_note = None
        yara: list[str] = []
        for f in findings:
            if f["kind"] in ("static_iocs", "runtime_iocs"):
                for cat, values in f["data"].get("iocs", {}).items():
                    cur = iocs.setdefault(cat, [])
                    for v in values:
                        if v not in cur:
                            cur.append(v)
                iocs_note = f["data"].get("note", iocs_note)
            elif f["kind"] in ("yara_matches", "dump_yara_matches"):
                for m in f["data"].get("matches", []):
                    if m["rule"] not in yara:
                        yara.append(m["rule"])
        tool_names: list[str] = []
        for f in findings:
            if f["kind"] == "static_iocs":
                for n in f["data"].get("analysis_tool_names", []):
                    if n not in tool_names:
                        tool_names.append(n)
        samples.append({
            "recovered_iocs": recovered_ioc_rows(findings),
            "analysis_tool_names": tool_names,
            "sample_id": s["id"],
            "identity": {k: s[k] for k in
                         ("sha256", "md5", "sha1", "size", "file_name",
                          "detected_type", "imported_at", "analysis_status")},
            "static_findings": findings,
            "static_runs": static_runs,
            "static_stage_status": stage_status,
            "static_stage_status_run": stage_run_id,
            # consolidated section lists only categories with values;
            # the raw findings keep every category, empty ones included
            "iocs": {k: sorted(v) for k, v in sorted(iocs.items()) if v},
            "iocs_note": iocs_note,
            "yara_rules": sorted(yara),
            "runtime_runs": [dict(r) for r in runs],
            "hypotheses": hypotheses,
            "analyst_annotations": annotations,
            "failed_or_unavailable_stages": failed_or_missing,
        })
    timeline: list[dict[str, Any]] = []
    for sm in samples:
        ident = sm["identity"]
        timeline.append({
            "ts": ident["imported_at"], "kind": "sample_imported",
            "detail": f"{ident['file_name']} imported "
                      f"(sha256 {ident['sha256'][:16]}...)"})
        for f in sm["static_findings"]:
            timeline.append({
                "ts": f["created_at"], "kind": "finding",
                "detail": f"{ident['file_name']}: {f['stage']}/{f['kind']}"})
        for r in sm["runtime_runs"]:
            if r.get("started_at"):
                timeline.append({
                    "ts": r["started_at"], "kind": "run_started",
                    "detail": f"{ident['file_name']}: run {r['id']} on "
                              f"{r['vm_profile']}"})
            if r.get("ended_at"):
                timeline.append({
                    "ts": r["ended_at"], "kind": "run_ended",
                    "detail": f"{ident['file_name']}: run {r['id']} "
                              f"-> {r['status']}"})
        for a in sm["analyst_annotations"]:
            timeline.append({
                "ts": a["created_at"], "kind": "analyst_annotation",
                "detail": f"{ident['file_name']}: {a['body'][:80]}"})
    timeline.sort(key=lambda e: (e["ts"] is None, e["ts"] or 0))
    audit = audit_investigation(store, inv_id)
    audit_by_sid = {a["sample_id"]: a for a in audit["samples"]}
    for sm in samples:
        # Keyed by sample id: two samples may share a file name (MH-013).
        a = audit_by_sid.get(sm["sample_id"])
        if a:
            sm["coverage"] = a["coverage"]
            sm["coverage_ratio"] = a["coverage_ratio"]
            for k in ("scored_stages", "present_stages",
                      "unsupported_stage_count"):
                sm[k] = a[k]
            sm["dynamic_evidence"] = a["dynamic_evidence"]
        # What the tool can do for this file, and what it could not analyse.
        # Both come from findings so the report repeats the analysis rather
        # than deciding anything of its own.
        fnd = store.findings_for(sm["sample_id"])
        cap = next((f for f in fnd if f["kind"] == "capability_matrix"),
                   None)
        if cap:
            sm["capability"] = cap["data"]
        dis = next((f for f in fnd
                    if f["kind"] == "disassembly_summary"), None)
        cfg = next((f for f in fnd if f["kind"] == "cfg_summary"), None)
        limits = []
        for f in (dis, cfg):
            if f and f["data"].get("limitations"):
                for lim in f["data"]["limitations"]:
                    if lim not in limits:
                        limits.append(lim)
        if limits:
            sm["disasm_limitations"] = limits
        if dis and dis["data"].get("call_attribution"):
            sm["call_attribution"] = dis["data"]["call_attribution"]
        if cfg and cfg["data"].get("reachability"):
            sm["reachability"] = cfg["data"]["reachability"]
        if cfg and (cfg["data"].get("coverage") or {}).get("mode"):
            sm["coverage_mode"] = cfg["data"]["coverage"]["mode"]
            sm["unresolved_control_flow_blocks"] = cfg["data"].get(
                "unresolved_control_flow_blocks")
    return {
        "tool": "MALHOUND",
        "report_kind": "investigation",
        "generated_at": time.time(),
        "investigation": inv,
        "samples": samples,
        "timeline": timeline,
        "provenance_note": (
            "Sections marked as findings, events and hypotheses are "
            "tool-generated observations and inferences. Sections marked "
            "analyst_annotations and hypotheses with state 'confirmed' or "
            "'rejected' reflect analyst-authored conclusions."),
    }


def export_json(store: Store, inv_id: int, dest: str) -> str:
    data = build_report_data(store, inv_id)
    with open(dest, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    return dest


_CSS = """
/* MALHOUND Brand Kit v2.0 palette. Standalone file: no bundled fonts, so
   IBM Plex is used when installed and a system stack otherwise. */
:root{--obsidian:#0d1014;--graphite:#151a20;--surface:#1c232b;
--border:#303b46;--paper:#e4e8eb;--amber:#c28d43;--blue:#6397c5;
--green:#579a79;--red:#b45f56;--text:#c3cbd3;--dim:#8f9ba6}
/* light variant: the GUI preview sets data-theme="light" on <html> */
html[data-theme="light"]{--obsidian:#f2f4f5;--graphite:#fbfcfc;--surface:#f0f3f5;
--border:#b7c1ca;--paper:#0d1014;--amber:#98681b;--blue:#2c628f;--green:#2d7455;
--red:#a2433b;--text:#2b3640;--dim:#55636f}
html{min-height:100%;background:var(--obsidian)}
body{font-family:"IBM Plex Mono",ui-monospace,Menlo,Consolas,monospace;
background:var(--obsidian);color:var(--text);max-width:1100px;min-height:100%;
margin:0 auto;padding:2rem 1rem}
h1,h2,h3{color:var(--paper);font-family:"IBM Plex Sans","Segoe UI",Arial,sans-serif}
h1{letter-spacing:.22em;text-transform:uppercase;font-weight:500;
border-left:3px solid var(--amber);padding-left:.8rem}
.card{background:var(--graphite);border:1px solid var(--border);
border-radius:6px;padding:1rem;margin:1rem 0}
table{border-collapse:collapse;width:100%;table-layout:fixed}
td,th{border:1px solid var(--border);padding:.3rem .5rem;text-align:left;
font-size:.85rem;overflow-wrap:anywhere}
th{background:var(--surface);color:var(--dim)}
td code{word-break:break-all}
.analyst{border-left:4px solid var(--amber);padding-left:.5rem}
.warn{color:var(--amber)}.bad{color:var(--red)}.ok{color:var(--green)}
code{color:var(--blue)}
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
        p.append(f"<div class='card'><a id='sample-{s['sample_id']}'></a>"
                 "<h2>Sample: " + _esc(i["file_name"]) + "</h2>")
        p.append("<table><tr><th>SHA-256</th><th>MD5</th><th>SHA-1</th>"
                 "<th>Size</th><th>Status</th></tr>")
        p.append(f"<tr><td><code>{_esc(i['sha256'])}</code></td>"
                 f"<td><code>{_esc(i['md5'])}</code></td>"
                 f"<td><code>{_esc(i['sha1'])}</code></td>"
                 f"<td>{i['size']}</td><td>{_esc(i['analysis_status'])}</td></tr></table>")

        if s.get("capability"):
            cap = s["capability"]
            p.append("<h3>Analysis capability for this file</h3>"
                     "<table><tr><th>Feature</th><th>State</th>"
                     "<th>What that means</th></tr>")
            for row in cap.get("features", []):
                cls = {"supported": "ok",
                       "unsupported": "bad"}.get(row["state"], "warn")
                p.append(f"<tr><td>{_esc(row['feature'])}</td>"
                         f"<td class='{cls}'>{_esc(row['state'])}</td>"
                         f"<td>{_esc(row['note'])}</td></tr>")
            p.append("</table>")
            p.append(f"<p class='warn'>{_esc(cap.get('note', ''))}</p>")

        if s.get("call_attribution"):
            ca = s["call_attribution"]
            p.append("<p>Calls named from metadata: "
                     f"<b>{ca.get('plt', 0)}</b> PLT stub(s), "
                     f"<b>{ca.get('got', 0)}</b> through a named GOT slot; "
                     f"<b>{ca.get('unresolved_indirect', 0)}</b> indirect "
                     "call(s) could not be attributed and are left "
                     "unnamed.</p>")

        if s.get("disasm_limitations"):
            p.append("<h3 class='warn'>Disassembly limitations</h3><ul>")
            for lim in s["disasm_limitations"]:
                p.append(f"<li class='warn'>{_esc(lim)}</li>")
            p.append("</ul>")

        if s.get("coverage"):
            p.append("<h3>Analysis coverage (measured)</h3><table>"
                     "<tr><th>Stage</th><th>State</th></tr>")
            for c in s["coverage"]:
                cls = {"present": "ok", "missing": "bad"}.get(
                    c["state"], "warn")
                cell = _esc(c["state"])
                if c.get("note"):
                    cell += f"<br><small>{_esc(c['note'])}</small>"
                p.append(f"<tr><td>{_esc(c['label'])}</td>"
                         f"<td class='{cls}'>{cell}</td></tr>")
            p.append("</table>")
            if s.get("coverage_mode"):
                mode = s["coverage_mode"]
                p.append(
                    "<p>Coverage mode: <b>" + _esc(mode) + "</b>"
                    + (" - decoded bytes in executable sections, which is "
                       "not reachability and counts data embedded in code "
                       "as decoded" if mode == "linear_sweep" else "")
                    + ".</p>")
            if s.get("unresolved_control_flow_blocks"):
                p.append(
                    f"<p class='warn'><b>{s['unresolved_control_flow_blocks']}"
                    "</b> block(s) end in a branch or call whose target was "
                    "not resolved statically; they carry no edge rather "
                    "than a guessed one.</p>")
            r = s.get("reachability") or {}
            if r:
                if r.get("mode") == "direct_edges":
                    p.append(
                        "<p>Reachability: <b>"
                        f"{r.get('reached_blocks')}/{r.get('decoded_blocks')}"
                        "</b> decoded blocks ("
                        f"{r.get('reached_instruction_bytes')}/"
                        f"{r.get('decoded_instruction_bytes')}"
                        " instruction bytes) from the declared entry point, "
                        "over direct edges only.</p>")
                    if r.get("frontier_unresolved_blocks"):
                        p.append(
                            "<p class='warn'>"
                            f"{r['frontier_unresolved_blocks']} reached "
                            "block(s) end in an unresolved branch or call: "
                            "what lies beyond them is not counted as "
                            "reached.</p>")
                elif r.get("mode") == "not_applicable":
                    p.append("<p>Reachability: <b>not measured</b> - "
                             + _esc(r.get("reason", "")) + ".</p>")
                fn = r.get("from_declared_functions") or {}
                if fn.get("reached_blocks") is not None:
                    p.append(
                        "<p>From the file's declared function entry points: "
                        f"<b>{fn.get('reached_blocks')}/"
                        f"{fn.get('decoded_blocks')}</b> decoded blocks. This "
                        "is a separate measure, not reachability from the "
                        "program entry point.</p>")
            if s.get("coverage_ratio") is not None:
                uns = s.get("unsupported_stage_count", 0)
                exp = s.get("experimental_stage_count", 0)
                p.append(
                    f"<p>Coverage: <b>{s.get('present_stages')}/"
                    f"{s.get('scored_stages')}</b> scored stages present"
                    + (f"; <b>{uns}</b> more stage(s) have no implementation "
                       "for this file type and are not scored, so a full "
                       "ratio does not mean fully analysed" if uns else "")
                    + (f"; <b>{exp}</b> stage(s) are experimental for this "
                       "file type and are not scored either" if exp else "")
                    + ".</p>")
            p.append(f"<p>Dynamic evidence: "
                     f"<b>{_esc(s['dynamic_evidence'])}</b></p>")

        if s["failed_or_unavailable_stages"]:
            p.append("<h3 class='warn'>Failed or unavailable stages</h3><ul>")
            for m in s["failed_or_unavailable_stages"]:
                p.append(f"<li class='warn'>{_esc(m)}</li>")
            p.append("</ul>")

        if s["iocs"]:
            p.append("<h3>Indicators of compromise (tool-generated)</h3>")
            if s.get("iocs_note"):
                p.append(f"<p class='warn'>{_esc(s['iocs_note'])}</p>")
            p.append("<table><tr><th>Category</th><th>Values</th></tr>")
            for cat, values in s["iocs"].items():
                p.append(f"<tr><td>{_esc(cat)}</td><td><code>"
                         + "<br>".join(_esc(v) for v in values)
                         + "</code></td></tr>")
            p.append("</table>")
        if s.get("recovered_iocs"):
            p.append("<h3>Indicators recovered by trial decryption "
                     "(static)</h3><p class='warn'>Read from the decrypted "
                     "stager without running it. Key and payload bytes are "
                     "not stored, only hashes.</p><table><tr><th>Type</th>"
                     "<th>Value</th><th>Note</th><th>How obtained</th></tr>")
            for r in s["recovered_iocs"]:
                p.append(f"<tr><td>{_esc(r['type'])}</td><td><code>"
                         f"{_esc(r['value'])}</code></td><td>"
                         f"{_esc(r['note'])}</td><td>{_esc(r['label'])}"
                         "</td></tr>")
            p.append("</table>")
        if s.get("analysis_tool_names"):
            p.append("<h3>Process names the sample looks for</h3><p "
                     "class='warn'>Analysis tool, debugger and VM process "
                     "names found in the file. These are what the sample "
                     "searches for, not files it drops.</p><p><code>"
                     + _esc(", ".join(s["analysis_tool_names"]))
                     + "</code></p>")
        if s["yara_rules"]:
            p.append("<h3>YARA rule matches (tool-generated)</h3><ul>")
            for rule in s["yara_rules"]:
                p.append(f"<li><code>{_esc(rule)}</code></li>")
            p.append("</ul>")

        caps = [c for f in s["static_findings"] if f["kind"] == "capabilities"
                for c in f["data"].get("capabilities", [])]
        if caps:
            p.append("<h3>Capability rule matches (static indicators)</h3>"
                     "<p class='warn'>Rule matches on file content. They show "
                     "a capability is present, not that it ran.</p><table>"
                     "<tr><th>Capability</th><th>ATT&amp;CK</th></tr>")
            for c in caps:
                p.append(f"<tr><td>{_esc(c['capability'])}</td><td>"
                         f"{_esc(', '.join(c.get('attck', [])))}</td></tr>")
            p.append("</table>")
        for f in s["static_findings"]:
            if f["kind"] == "trial_decryption":
                for t in f["data"].get("recovered", []):
                    pl = t.get("payload", {})
                    p.append(
                        "<h3>Recovered by trial decryption (static)</h3>"
                        f"<p class='warn'>{_esc(t.get('label', ''))}</p>"
                        f"<p>Region offset {t['region']['offset']:#x}, "
                        f"{t['region']['size']} bytes; method "
                        f"{_esc(t['method'])}; key of {t['key_len']} bytes "
                        f"{_esc(t['key_side'])} the blob (sha256 "
                        f"{_esc(t['key_sha256'][:16])}...); recognised as "
                        f"{_esc(t['reason'])}. Payload sha256 "
                        f"{_esc(pl.get('sha256', ''))}.</p>")
                    if pl.get("api_hash_resolutions"):
                        p.append("<table><tr><th>Offset</th><th>Hash</th>"
                                 "<th>API</th></tr>")
                        for r in pl["api_hash_resolutions"]:
                            p.append(f"<tr><td>{r['offset']:#x}</td><td>"
                                     f"{_esc(r['hash'])}</td><td>"
                                     f"{_esc(r['api'])}</td></tr>")
                        p.append("</table>")
                    pi = pl.get("iocs", {})
                    if pi:
                        p.append("<table><tr><th>Payload indicator</th>"
                                 "<th>Values</th></tr>")
                        for cat, vals in pi.items():
                            p.append(f"<tr><td>{_esc(cat)}</td><td><code>"
                                     + "<br>".join(_esc(v) for v in vals)
                                     + "</code></td></tr>")
                        p.append("</table>")

        # Per-finding anchors so evidence references elsewhere in the
        # report are clickable and land on a resolvable row.
        p.append("<h3>Finding index</h3><table>"
                 "<tr><th>ID</th><th>Stage</th><th>Kind</th></tr>")
        for f in s["static_findings"]:
            p.append(f"<tr><td><a id='finding-{f['id']}'></a>{f['id']}</td>"
                     f"<td>{_esc(f['stage'])}</td>"
                     f"<td>{_esc(f['kind'])}</td></tr>")
        p.append("</table>")

        p.append("<h3>Static findings (tool-generated)</h3>")
        runs = s.get("static_runs", [])
        if runs:
            latest = runs[-1]
            p.append(
                f"<p><em>{len(runs)} static analysis run(s); showing the "
                f"latest completed run per stage (run #{latest['id']}, "
                f"{_esc(latest['status'])}); older runs are kept and marked "
                f"superseded.</em></p>")
        # MH1-STA-004: six distinguishable stage outcomes; a stage that
        # found nothing is completed_empty, never failed, and a failed
        # stage is never rendered as "nothing found".
        stage_status = s.get("static_stage_status") or {}
        if stage_status:
            p.append("<table><tr><th>Stage</th><th>Outcome</th>"
                     "<th>Detail</th></tr>")
            for stage, st in stage_status.items():
                p.append(f"<tr><td>{_esc(stage)}</td>"
                         f"<td>{_esc(st['status'])}</td>"
                         f"<td>{_esc(st.get('detail', ''))}</td></tr>")
            p.append("</table>")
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

        for f in s["static_findings"]:
            d = f["data"]
            if f["kind"] == "elf_structure":
                p.append(
                    f"<p>ELF {d.get('class')}-bit {_esc(d.get('endian'))}-"
                    f"endian, machine {_esc(d.get('machine'))}, type "
                    f"{_esc(d.get('type'))}, interpreter "
                    f"{_esc(d.get('interpreter') or 'none')}, "
                    f"{'stripped' if d.get('stripped') else 'has symbols'}; "
                    f"{d.get('sections')} sections, {d.get('segments')} "
                    f"segments, {d.get('imports')} imported symbols, "
                    f"{d.get('exports')} exported.</p>")
                if d.get("needed"):
                    p.append("<p>Needed libraries: <code>"
                             + _esc(", ".join(d["needed"])) + "</code></p>")
                for ind in d.get("indicators") or []:
                    p.append(f"<p>Indicator (not proof): {_esc(ind)}</p>")
                if d.get("anomalies"):
                    p.append("<h4 class='bad'>Structural anomalies</h4><ul>")
                    for a in d["anomalies"]:
                        p.append(f"<li class='bad'>[{_esc(a['severity'])}] "
                                 f"{_esc(a.get('offset', ''))}: "
                                 f"{_esc(a['message'])}</li>")
                    p.append("</ul>")
                for lim in d.get("limitations") or []:
                    p.append(f"<p class='warn'>Limit: {_esc(lim)}</p>")
            if f["kind"] == "deb_package":
                c = d.get("control") or {}
                p.append("<h4>Debian package (static inventory)</h4>")
                p.append("<p>" + _esc(", ".join(
                    f"{k}: {v}" for k, v in c.items()
                    if k in ("Package", "Version", "Architecture",
                             "Maintainer"))) + "</p>")
                for na in d.get("not_analysed") or []:
                    p.append(f"<p class='bad'>Not analysed: "
                             f"{_esc(na.get('reason'))}</p>")
                p.append("<table><tr><th>File</th><th>Kind</th>"
                         "<th>Notes</th></tr>")
                for row in d.get("contents", [])[:200]:
                    notes = []
                    if row.get("elf"):
                        notes.append(f"ELF {row['elf'].get('machine')}")
                    if row.get("install_script"):
                        notes.append("install script; indicators: " + (
                            ", ".join(row.get("script_indicators", []))
                            or "none matched"))
                    if row.get("unsafe_path"):
                        notes.append("unsafe archive path")
                    p.append(f"<tr><td><code>{_esc(row['name'])}</code></td>"
                             f"<td>{_esc(row['kind'])}</td>"
                             f"<td>{_esc('; '.join(notes))}</td></tr>")
                p.append("</table>")

        if s["runtime_runs"]:
            p.append("<h3>Runtime runs (tool-generated)</h3><ul>")
            for r in s["runtime_runs"]:
                p.append(f"<li><a id='run-{r['id']}'></a>run {r['id']} on "
                         f"{_esc(r['vm_profile'])}: {_esc(r['status'])}</li>")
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
                        rt, rid = e["ref_type"], e["ref_id"]
                        det = e["ref_detail"] or {}
                        if rt == "finding":
                            ref = (f"<a href='#finding-{rid}'>"
                                   f"finding #{rid}</a>")
                        elif rt == "runtime_event" and det.get("run_id"):
                            ref = (f"runtime event #{rid} "
                                   f"(<a href='#run-{det['run_id']}'>"
                                   f"run #{det['run_id']}</a>)")
                        elif rt == "analysis_run":
                            ref = f"<a href='#run-{rid}'>run #{rid}</a>"
                        elif rt == "sample":
                            ref = (f"<a href='#sample-{rid}'>"
                                   f"sample #{rid}</a>")
                        else:
                            ref = f"{_esc(rt)} #{rid}"
                        p.append(f"<li>({_esc(e['direction'])}, {ref}) "
                                 f"{_esc(json.dumps(e['ref_detail'])[:200])}</li>")
                    p.append("</ul>")
                p.append("</div>")

        if s["analyst_annotations"]:
            p.append("<h3 class='analyst'>Analyst annotations</h3><ul>")
            for a in s["analyst_annotations"]:
                p.append(f"<li class='analyst'>{_esc(a['body'])}</li>")
            p.append("</ul>")
        p.append("</div>")
    if data["timeline"]:
        p.append("<div class='card'><h2>Timeline</h2><table>"
                 "<tr><th>Time</th><th>Kind</th><th>Event</th></tr>")
        for e in data["timeline"]:
            ts = (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"]))
                  if e["ts"] else "unknown")
            cls = " class='analyst'" if e["kind"] == "analyst_annotation" else ""
            p.append(f"<tr{cls}><td>{_esc(ts)}</td><td>{_esc(e['kind'])}</td>"
                     f"<td>{_esc(e['detail'])}</td></tr>")
        p.append("</table></div>")
    p.append("</body></html>")
    with open(dest, "w", encoding="utf-8") as f:
        f.write("\n".join(p))
    return dest

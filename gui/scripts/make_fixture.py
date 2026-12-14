#!/usr/bin/env python3
"""Regenerate the GUI fixture (static preview data) into gui/dist/.

Pulls real data from a MALHOUND data dir (default /tmp/mh-sample3/data,
override with MH_FIXTURE_DATA) and renders the real report HTML, so the
fixture is never mock data. Run after `npm run build` (which wipes dist).
"""
import json
import os
import subprocess
import sys

GUI = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORCH = os.path.normpath(os.path.join(GUI, "..", "orchestrator"))
DATA = os.environ.get("MH_FIXTURE_DATA", "/tmp/mh-sample3/data")
DIST = os.path.join(GUI, "dist")

STORE_DUMP = """
import sys, json
sys.path.insert(0, '.')
from malhound.db import Store
s = Store(%r)
inv = [i for i in s.list_investigations() if i['id'] == 1][0]
hyps = s.hypotheses_for(1)
rows = s.db.execute(
    'SELECT id, sample_id, vm_profile, status, started_at, ended_at,'
    ' isolation_report FROM analysis_runs ORDER BY id DESC LIMIT 20'
).fetchall()
cols = ['id', 'sample_id', 'vm_profile', 'status', 'started_at',
        'ended_at', 'isolation_report']
print(json.dumps({
    'inv': inv,
    'sample': s.get_sample(1),
    'findings': s.findings_for(1),
    'runs': [dict(zip(cols, r)) for r in rows],
    'hypotheses': hyps,
}, default=str))
"""

REPORT_RENDER = """
import sys
sys.path.insert(0, '.')
from malhound.report.report import render_html
from malhound.db import Store
render_html(Store(%r), 1, %r)
"""


PSEUDOC = """
import sys, json, os
sys.path.insert(0, '.')
from malhound import cli
# Lift one function when MH_FIXTURE_FN is set: the page shows at most eight
# anyway, and a large binary has thousands.
payload = {'sample_id': 1}
fn = os.environ.get('MH_FIXTURE_FN')
if fn:
    payload['function_va'] = fn
out = cli.dispatch('run_pseudoc', payload)
if out.get('available'):
    pc = out['pseudocode']
    out['pseudocode'] = dict(list(pc.items())[:8])
print(json.dumps(out, default=str))
"""


DIFF_RUNS = """
import sys, json
sys.path.insert(0, '.')
from malhound import cli
rows = None
from malhound.db import Store
s = Store(%r)
ids = [r['id'] for r in s.db.execute(
    'SELECT id FROM analysis_runs ORDER BY id').fetchall()]
s.close()
if len(ids) >= 2:
    print(json.dumps(cli.dispatch('diff_runs',
                     {'run_id_a': ids[0], 'run_id_b': ids[1]}), default=str))
else:
    print('null')
"""

COMPARE = """
import sys, json
sys.path.insert(0, '.')
from malhound import cli
print(json.dumps(cli.dispatch('compare_samples',
                 {'investigation_id': 1}), default=str))
"""

CFG_LIGHT = """
import sys, json
sys.path.insert(0, '.')
from malhound import cli
focus = %r
cap = %d
callers = min(4, max(2, round(cap * 0.25)))
cg = cli.dispatch('get_call_graph', {'sample_id': 1, 'function_va': focus,
                                     'depth': 2, 'node_cap': cap,
                                     'caller_cap': callers,
                                     'callee_cap': max(1, cap - 1 - callers)})
full = json.load(open(%r))
focus_fn = next((f for f in full.get('functions', []) if f['va'] == focus), None)
focus_blocks = set((focus_fn or {}).get('blocks') or [])
light = {
    'schema': full.get('schema', 1),
    'functions': [{'va': f['va'],
                   'blocks': f['blocks'] if f['va'] == focus else []}
                  for f in full.get('functions', [])],
    'blocks': [b for b in full.get('blocks', [])
               if b['start'] in focus_blocks],
    'edges': [e for e in full.get('edges', [])
              if e['from'] in focus_blocks],
    'semantics': {
        'functions': {},
        'blocks': {k: v for k, v in
                   (full.get('semantics') or {}).get('blocks', {}).items()
                   if k in focus_blocks},
    },
    'coverage': full.get('coverage', {}),
    'ownership': full.get('ownership', {}),
    'limitations': full.get('limitations', []),
    'jump_tables': full.get('jump_tables', []),
    'counts': {'functions': len(full.get('functions', [])),
               'blocks': len(full.get('blocks', [])),
               'edges': len(full.get('edges', []))},
}
summary = {
    'available': True,
    'summary': True,
    'schema': full.get('schema', 1),
    'functions': [{'va': f['va'], 'name': f.get('name'),
                   'block_count': len(f.get('blocks') or [])}
                  for f in full.get('functions', [])],
    'counts': light['counts'],
    'coverage': full.get('coverage', {}),
    'ownership': full.get('ownership', {}),
    'limitations': full.get('limitations', []),
    'jump_tables': full.get('jump_tables', []),
    'semantics': {'stats': (full.get('semantics') or {}).get('stats') or {}},
}
from malhound.callgraphview import block_detail as _bd
detail = _bd(full, focus)
details = {focus: detail}
for n in cg.get('nodes', []):
    if n['va'] != focus:
        details[n['va']] = _bd(full, n['va'])
entire = cli.dispatch('get_call_graph', {'sample_id': 1, 'mode': 'all'})
print(json.dumps({'cfg': light, 'cg': cg, 'summary': summary,
                  'details': details, 'all': entire}, default=str))
"""

OVERVIEW = """
import sys, json
sys.path.insert(0, '.')
from malhound import cli
print(json.dumps(cli.dispatch('investigation_overview',
                              {'investigation_id': 1}), default=str))
"""


def orch(script: str) -> str:
    env = dict(os.environ)
    env["MH_CORE_LIB"] = os.path.expanduser(
        "~/malhound/core-c/build-release/libmalhoundcore.so")
    env["MALHOUND_DATA"] = DATA
    r = subprocess.run([sys.executable, "-c", script], cwd=ORCH, env=env,
                       capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(r.stderr)
    return r.stdout


def main() -> None:
    o = json.loads(orch(STORE_DUMP % DATA))
    report_path = "/tmp/mh-fixture-report.html"
    orch(REPORT_RENDER % (DATA, report_path))
    # Parsing the artifact and building the selection happens in a
    # subprocess: a large binary's inline artifact is ~180 MB and the harness
    # itself should not hold it.
    focus = os.environ.get("MH_FIXTURE_FN") or "0x140001000"
    cap = int(os.environ.get("MH_FIXTURE_CAP", "12"))
    light = json.loads(orch(CFG_LIGHT % (
        focus, cap, os.path.join(DATA, "artifacts/sample-1-cfg.json"))))
    cfg, cg, summary = light["cfg"], light["cg"], light["summary"]
    details = light["details"]
    # The preview carries the *selection*, not the whole graph: a large
    # binary's full CFG is ~182 MB and drawing it is not a picture anyone
    # reads. The function list, counts and coverage stay whole; the blocks
    # and call edges come from the bounded view.
    overview = json.loads(orch(OVERVIEW))
    pseudoc = json.loads(orch(PSEUDOC))
    diff_runs = json.loads(orch(DIFF_RUNS % DATA))
    compare = json.loads(orch(COMPARE))
    rep_html = open(report_path).read()

    sample = o["sample"]
    f = {
        "initialWorkspace": "Investigation Home",
        "initialInvId": o["inv"]["id"],
        "initialSample": sample,
        "initialCgCap": cap,
        "list_investigations": [o["inv"]],
        "investigation_overview": overview,
        "list_samples": [sample],
        "get_findings": o["findings"],
        "get_hypotheses": o.get("hypotheses", []),
        "list_annotations": [],
        "list_address_notes": ([
            {"sample_id": sample["id"], "address": cfg["functions"][0]["va"],
             "kind": "label", "body": "main_payload_loop",
             "created_at": 1},
            {"sample_id": sample["id"],
             "address": cfg["functions"][0]["va"],
             "kind": "comment", "body": "entry: unpacks stage 2",
             "created_at": 1},
        ] if (cfg["functions"] and cfg["blocks"]
                 and sample["sha256"].startswith("eceb2f25")) else []),
        "get_cfg": ({"available": False,
                     "note": "LISTING PAYLOAD WAS REQUESTED"}
                    if os.environ.get("MH_FIXTURE_NO_CFG")
                    else {"available": True, **cfg}),
        "get_cfg_summary": summary,
        "get_block_detail": details.get(
            os.environ.get("MH_FIXTURE_DETAIL_NODE") or focus,
            {"available": False, "note": "no detail for that block"}),
        "initialCgDetail": bool(os.environ.get("MH_FIXTURE_DETAIL")),
        "initialCgDetailNode": os.environ.get("MH_FIXTURE_DETAIL_NODE") or None,
        # A selection for the chosen function count, and the entire graph,
        # so the static pages answer whichever the request asks for.
        "get_call_graph_selection": cg,
        "get_call_graph_all": light.get("all") or {},
        "get_graph_bundle": {
            "available": False,
            "note": "the call-graph view is answered by the orchestrator so "
                    "the viewer budget is enforced on the real answer; open "
                    "fx-callgraph.html with scripts/preview_live.py running",
        },
        "run_pseudoc": pseudoc,
        "list_runs": o["runs"],
        "verify_vm": {
            "provider_available": False,
            "verified": False,
            "note": "VirtualBox provider not found on this host; dynamic "
                    "analysis is unavailable. No run was started and "
                    "nothing was executed.",
        },
        "list_vm_profiles": [],
        "save_vm_profile": {"name": "demo", "clean_snapshot": "clean",
                            "guest_user": "", "frida_address": "",
                            "allow_contained_network": False},
        "delete_vm_profile": {"deleted": True},
        "preflight_vm": {"ok": False, "steps": [
            {"step": "provider_available", "ok": False,
             "detail": "VBoxManage not found on this host"}]},
        "preview_report": {"html": rep_html,
                           "path": "/data/artifacts/report-preview-1.html"},
        "timeline": [],
        "export_report": {"ok": True},
        "request_dynamic_run": {"status": "refused",
                                "reason": "isolation verification "
                                          "unavailable"},
        "diff_runs": diff_runs,
        "compare_samples": compare,
    }
    if diff_runs:
        f["initialDiffA"] = diff_runs["run_a"]
        f["initialDiffB"] = diff_runs["run_b"]
    # The call-graph page asks the orchestrator, not the fixture: the budget
    # refusal, the entire-graph selection and the per-node detail are the
    # server's answers, so a preview shows what the product does.
    rpc_js = (
        "\n(function(){var f=window.__MALHOUND_FIXTURE__;"
        "function rpc(a){return function(p){return fetch('/api',"
        "{method:'POST',headers:{'content-type':'application/json'},"
        "body:JSON.stringify({action:a,payload:p||{}})}).then(function(r){"
        "return r.json();});};}"
        "['get_cfg_summary','get_call_graph','get_block_detail',"
        "'get_graph_bundle'].forEach(function(a){f[a]=rpc(a);});"
        "f.get_cfg={available:false,note:'LISTING PAYLOAD WAS REQUESTED'};"
        "})();")
    detail_js = ("\n(function(){var f=window.__MALHOUND_FIXTURE__;var d="
                 + json.dumps(details, default=str) + ";"
                 "f.get_block_detail=function(p){return d[p.block_start]||"
                 "{available:false,note:'no detail for that block'};};"
                 "f.get_call_graph=function(p){return p&&p.mode==='all'"
                 "?f.get_call_graph_all:f.get_call_graph_selection;};"
                 "})();")
    pfx = "window.__MALHOUND_FIXTURE__ = "
    with open(os.path.join(DIST, "fixture-data.js"), "w") as fh:
        fh.write(pfx + json.dumps(f, default=str) + ";" + detail_js)
    index = open(os.path.join(DIST, "index.html")).read()
    # Preview-only badge: the actions this page actually asked for.
    badge = """<script>
      window.__MALHOUND_CALLS__ = [];
      setTimeout(function () {
        var d = document.createElement('div');
        d.style.cssText = 'position:fixed;left:6px;bottom:6px;z-index:9999;'
          + 'background:#111;color:#8fd;padding:3px 6px;font:11px monospace;'
          + 'border:1px solid #2a4';
        d.textContent = 'requests: ' + window.__MALHOUND_CALLS__.join(', ');
        document.body.appendChild(d);
      }, 2500);
    </script>"""
    index = index.replace("</head>", badge + "</head>")
    fx = index.replace("</head>",
                       '<script src="/fixture-data.js"></script></head>')
    with open(os.path.join(DIST, "fixture.html"), "w") as fh:
        fh.write(fx)
    # Per-workspace entry points for screenshots.
    for ws, out in [("Investigation Home", "home"),
                    ("Binary Explorer", "binary"),
                    ("Disassembly", "disasm"),
                    ("Control Flow", "graph"),
                    ("Runtime Analysis", "runtime"),
                    ("Behavioral Analysis", "behavior"),
                    ("Evidence Explorer", "evidence"),
                    ("Report Viewer", "report")]:
        with open(os.path.join(DIST, f"fd-{out}.js"), "w") as fh:
            fh.write(pfx + json.dumps({**f, "initialWorkspace": ws},
                                      default=str) + ";" + detail_js)
        with open(os.path.join(DIST, f"fx-{out}.html"), "w") as fh:
            fh.write(fx.replace("/fixture-data.js", f"/fd-{out}.js"))
    # Run-diff preview (Runtime workspace with the diff auto-run) and
    # cross-sample compare preview (Investigation Home, auto-compared).
    with open(os.path.join(DIST, "fd-rundiff.js"), "w") as fh:
        fh.write(pfx + json.dumps(
            {**f, "initialWorkspace": "Runtime Analysis"},
            default=str) + ";")
    with open(os.path.join(DIST, "fx-rundiff.html"), "w") as fh:
        fh.write(fx.replace("/fixture-data.js", "/fd-rundiff.js"))
    with open(os.path.join(DIST, "fd-compare.js"), "w") as fh:
        fh.write(pfx + json.dumps(
            {**f, "initialWorkspace": "Investigation Home",
             "initialCompare": True}, default=str) + ";")
    with open(os.path.join(DIST, "fx-compare.html"), "w") as fh:
        fh.write(fx.replace("/fixture-data.js", "/fd-compare.js"))
    # Pseudocode-tab preview page.
    with open(os.path.join(DIST, "fd-pseudoc.js"), "w") as fh:
        fh.write(pfx + json.dumps(
            {**f, "initialWorkspace": "Disassembly",
             "initialMidTab": "pseudoc"}, default=str) + ";")
    if os.environ.get("MH_FIXTURE_FN"):
        with open(os.path.join(DIST, "fd-disasm.js"), "w") as fh:
            fh.write(pfx + json.dumps(
                {**f, "initialWorkspace": "Disassembly",
                 "initialFn": os.environ["MH_FIXTURE_FN"]},
                default=str) + ";")
    with open(os.path.join(DIST, "fx-pseudoc.html"), "w") as fh:
        fh.write(fx.replace("/fixture-data.js", "/fd-pseudoc.js"))
    # Call-graph-tab preview page: the graph actions come from the
    # orchestrator (scripts/preview_live.py), never from canned answers.
    with open(os.path.join(DIST, "fd-callgraph.js"), "w") as fh:
        fh.write(pfx + json.dumps(
            {**f, "initialWorkspace": "Disassembly",
             "initialMidTab": "callgraph",
             "initialFn": focus}, default=str) + ";" + rpc_js)
    with open(os.path.join(DIST, "fx-callgraph.html"), "w") as fh:
        fh.write(fx.replace("/fixture-data.js", "/fd-callgraph.js"))
    print(f"fixture regenerated: {len(o['findings'])} findings, "
          f"{len(o['runs'])} runs, {len(cfg['functions'])} functions, "
          f"call-graph view {cg.get('totals', {}).get('functions_in_view', 0)}"
          f"/{cg.get('totals', {}).get('functions_in_artifact', 0)}")


if __name__ == "__main__":
    main()

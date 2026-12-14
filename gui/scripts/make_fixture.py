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
    cfg = json.load(open(os.path.join(DATA, "artifacts/sample-1-cfg.json")))
    # A sharded artifact (schema 2) is an index; the preview embeds the one
    # function it shows rather than every block of the sample.
    cfg_one = None
    if cfg.get("schema") == 2:
        sys.path.insert(0, ORCH)
        from malhound.cfgstore import read_function
        fn = os.environ.get("MH_FIXTURE_FN") or (cfg["functions"][0]["va"]
                                                 if cfg.get("functions") else None)
        if fn:
            cfg_one = read_function(cfg, os.path.join(DATA, "artifacts"), fn)
            cfg_one = {"available": True, **cfg_one} if cfg_one else {"available": False}
    overview = json.loads(orch(OVERVIEW))
    pseudoc = json.loads(orch(PSEUDOC))
    diff_runs = json.loads(orch(DIFF_RUNS % DATA))
    compare = json.loads(orch(COMPARE))
    rep_html = open(report_path).read()

    sample = o["sample"]
    # first instruction of the sample, from the index or the embedded slice
    first_insn = None
    for src in (cfg.get("blocks"), (cfg_one or {}).get("blocks")):
        if src and src[0].get("instructions"):
            first_insn = src[0]["instructions"][0]["va"]
            break
    f = {
        "initialWorkspace": "Investigation Home",
        "initialInvId": o["inv"]["id"],
        "initialSample": sample,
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
             "address": first_insn,
             "kind": "comment", "body": "entry: unpacks stage 2",
             "created_at": 1},
        ] if (first_insn and sample["sha256"].startswith("eceb2f25"))
            else []),
        "get_cfg": {"available": True, **cfg},
        # only the selected function is embedded; the harness answers
        # get_cfg_function from it and says so for anything else
        "cfg_functions": ({cfg_one["va"]: cfg_one}
                          if cfg_one and cfg_one.get("available") else {}),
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
    pfx = ("window.__MALHOUND_FIXTURE__ = ")
    # get_cfg_function needs a function, not data: answer from cfg_functions
    # and report honestly when the preview does not embed that function.
    post = (";(function(){var f=window.__MALHOUND_FIXTURE__;"
            "f.get_cfg_function=function(p){var r=f.cfg_functions[p.function_va];"
            "return r||{available:false,note:'this preview embeds one function'};};})();")
    with open(os.path.join(DIST, "fixture-data.js"), "w") as fh:
        fh.write(pfx + json.dumps(f, default=str) + ";" + post)
    index = open(os.path.join(DIST, "index.html")).read()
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
                                      default=str) + ";" + post)
        with open(os.path.join(DIST, f"fx-{out}.html"), "w") as fh:
            fh.write(fx.replace("/fixture-data.js", f"/fd-{out}.js"))
    # Run-diff preview (Runtime workspace with the diff auto-run) and
    # cross-sample compare preview (Investigation Home, auto-compared).
    with open(os.path.join(DIST, "fd-rundiff.js"), "w") as fh:
        fh.write(pfx + json.dumps(
            {**f, "initialWorkspace": "Runtime Analysis"},
            default=str) + ";" + post)
    with open(os.path.join(DIST, "fx-rundiff.html"), "w") as fh:
        fh.write(fx.replace("/fixture-data.js", "/fd-rundiff.js"))
    with open(os.path.join(DIST, "fd-compare.js"), "w") as fh:
        fh.write(pfx + json.dumps(
            {**f, "initialWorkspace": "Investigation Home",
             "initialCompare": True}, default=str) + ";" + post)
    with open(os.path.join(DIST, "fx-compare.html"), "w") as fh:
        fh.write(fx.replace("/fixture-data.js", "/fd-compare.js"))
    # Pseudocode-tab preview page.
    with open(os.path.join(DIST, "fd-pseudoc.js"), "w") as fh:
        fh.write(pfx + json.dumps(
            {**f, "initialWorkspace": "Disassembly",
             "initialMidTab": "pseudoc"}, default=str) + ";" + post)
    if os.environ.get("MH_FIXTURE_FN"):
        with open(os.path.join(DIST, "fd-disasm.js"), "w") as fh:
            fh.write(pfx + json.dumps(
                {**f, "initialWorkspace": "Disassembly",
                 "initialFn": os.environ["MH_FIXTURE_FN"]},
                default=str) + ";" + post)
    with open(os.path.join(DIST, "fx-pseudoc.html"), "w") as fh:
        fh.write(fx.replace("/fixture-data.js", "/fd-pseudoc.js"))
    # Call-graph-tab preview page (entry paths + neighborhood graph).
    with open(os.path.join(DIST, "fd-callgraph.js"), "w") as fh:
        fh.write(pfx + json.dumps(
            {**f, "initialWorkspace": "Disassembly",
             "initialMidTab": "callgraph",
             "initialFn": os.environ.get("MH_FIXTURE_FN")
                          or cfg["functions"][0]["va"]}, default=str) + ";" + post)
    with open(os.path.join(DIST, "fx-callgraph.html"), "w") as fh:
        fh.write(fx.replace("/fixture-data.js", "/fd-callgraph.js"))
    print(f"fixture regenerated: {len(o['findings'])} findings, "
          f"{len(o['runs'])} runs, {len(cfg['functions'])} functions")


if __name__ == "__main__":
    main()

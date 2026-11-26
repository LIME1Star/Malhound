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
import sys, json
sys.path.insert(0, '.')
from malhound import cli
out = cli.dispatch('run_pseudoc', {'sample_id': 1})
if out.get('available'):
    pc = out['pseudocode']
    out['pseudocode'] = dict(list(pc.items())[:8])
print(json.dumps(out, default=str))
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
    overview = json.loads(orch(OVERVIEW))
    pseudoc = json.loads(orch(PSEUDOC))
    rep_html = open(report_path).read()

    sample = o["sample"]
    f = {
        "initialWorkspace": "Investigation Home",
        "initialSample": sample,
        "list_investigations": [o["inv"]],
        "investigation_overview": overview,
        "list_samples": [sample],
        "get_findings": o["findings"],
        "get_hypotheses": o.get("hypotheses", []),
        "list_annotations": [],
        "get_cfg": {"available": True, **cfg},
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
    }
    pfx = "window.__MALHOUND_FIXTURE__ = "
    with open(os.path.join(DIST, "fixture-data.js"), "w") as fh:
        fh.write(pfx + json.dumps(f, default=str) + ";")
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
                                      default=str) + ";")
        with open(os.path.join(DIST, f"fx-{out}.html"), "w") as fh:
            fh.write(fx.replace("/fixture-data.js", f"/fd-{out}.js"))
    # Pseudocode-tab preview page.
    with open(os.path.join(DIST, "fd-pseudoc.js"), "w") as fh:
        fh.write(pfx + json.dumps(
            {**f, "initialWorkspace": "Disassembly",
             "initialMidTab": "pseudoc"}, default=str) + ";")
    with open(os.path.join(DIST, "fx-pseudoc.html"), "w") as fh:
        fh.write(fx.replace("/fixture-data.js", "/fd-pseudoc.js"))
    print(f"fixture regenerated: {len(o['findings'])} findings, "
          f"{len(o['runs'])} runs, {len(cfg['functions'])} functions")


if __name__ == "__main__":
    main()

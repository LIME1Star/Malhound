"""MH1-RPT-001: explicit UTF-8 on every text read/write; reports generate
under an ASCII locale with non-ASCII sample content."""
from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import sys

PKG = pathlib.Path(__file__).resolve().parent.parent / "malhound"


def _bare_text_ios():
    for path in sorted(PKG.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            # open(...) in text mode without encoding=
            if (isinstance(node.func, ast.Name) and node.func.id == "open"):
                kw = {k.arg for k in node.keywords}
                mode = None
                if len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
                    mode = node.args[1].value
                for k in node.keywords:
                    if k.arg == "mode" and isinstance(k.value, ast.Constant):
                        mode = k.value.value
                if mode and "b" in str(mode):
                    continue
                if "encoding" not in kw:
                    yield f"{path}:{node.lineno} open(mode={mode!r})"
            # Path.read_text()/write_text() without encoding=
            if (isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("read_text", "write_text")):
                kw = {k.arg for k in node.keywords}
                if "encoding" not in kw:
                    yield f"{path}:{node.lineno} {node.func.attr}()"


def test_no_bare_text_mode_io_in_orchestrator():
    offenders = list(_bare_text_ios())
    assert offenders == [], "text I/O without encoding=: " + "; ".join(offenders)


def test_report_generates_under_ascii_locale(tmp_path):
    # A sample whose strings are non-ASCII must render under LC_ALL=C with
    # PYTHONUTF8=0: before RPT-001 the bare open(dest, "w") picked the
    # locale encoding and died with UnicodeEncodeError.
    orch = PKG.parent
    script = r'''
import sys
sys.path.insert(0, r"%s")
from pathlib import Path
from malhound.cli import dispatch

d = sys.argv[1]
data = (b"MZ" + b"\x00" * 58 + (64).to_bytes(4, "little") + b"PE\x00\x00"
        + b"\x00" * 200
        + "f\u00fcr stra\u00dfe \u4e2d\u6587 \U0001f600\x00".encode("utf-8"))
exe = Path(d) / "intl.exe"
exe.write_bytes(data)
inv = dispatch("create_investigation", {"name": "i", "data_dir": d})["id"]
sid = dispatch("import_sample",
               {"investigation_id": inv, "path": str(exe),
                "data_dir": d})["sample_id"]
dispatch("run_static_analysis", {"sample_id": sid, "data_dir": d})
dispatch("add_annotation",
         {"target_type": "sample", "target_id": sid,
          "body": "f\u00fcr stra\u00dfe \u4e2d\u6587 \U0001f600",
          "data_dir": d})
out = dispatch("export_report",
               {"investigation_id": inv, "dest": str(Path(d) / "r.html"),
                "format": "html", "data_dir": d})
text = Path(out["dest"]).read_text(encoding="utf-8")
assert "f\u00fcr" in text and "\u4e2d\u6587" in text
print("REPORT-OK")
''' % str(orch)
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["PYTHONUTF8"] = "0"
    env["MH_CORE_LIB"] = str(
        orch.parent / "core-c" / "build-release" / "libmalhoundcore.so")
    proc = subprocess.run([sys.executable, "-c", script, str(tmp_path)],
                          capture_output=True, text=True, env=env,
                          cwd=str(orch), timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert "REPORT-OK" in proc.stdout

"""Run the accuracy baseline over corpus/benign plus the vendored PuTTY fixture.

    python scripts/run_baseline.py [out.json]

Prints one line per sample and a summary of false positives. Every sample
here is benign, so this measures noise, not detection rate.
"""
import json
import shutil
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / "orchestrator"))
from malhound.baseline import run_baseline  # noqa: E402

out = sys.argv[1] if len(sys.argv) > 1 else "baseline.json"
with tempfile.TemporaryDirectory() as td:
    for f in (root / "corpus" / "benign").glob("*.exe"):
        shutil.copy(f, td)
    shutil.copy(root / "orchestrator/tests/fixtures/putty-0.85-w64.exe", td)
    exp = json.loads((root / "corpus/benign/expectations.json").read_text())
    exp["putty-0.85-w64.exe"] = {"benign": True, "max_ioc_total": 30}
    (Path(td) / "expectations.json").write_text(json.dumps(exp))
    res = run_baseline(td, out)
n = len(res["samples"])
fp = sum(1 for m in res["samples"]
         if m["rules"].get("yara_hits") or m["rules"].get("capability_hits"))
for m in res["samples"]:
    print(f'{m["name"]:28} iocs={m["ioc_total"]:3} functions={m["functions"]:5} '
          f'structured={m["structured_ratio"]} rules={m["rules"].get("yara_hits")}'
          f'{m["rules"].get("capability_hits")}')
print(f"{fp} of {n} benign samples had at least one rule hit (all false positives)")
print("total IOC candidates:", sum(m["ioc_total"] for m in res["samples"]))

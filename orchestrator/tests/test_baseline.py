"""Known-sample baseline harness (M6)."""
import json

from malhound.baseline import run_baseline
from tests.test_orchestrator import make_min_pe


def test_baseline_measures_and_verifies(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    pe = make_min_pe(corpus / "known.exe")
    with open(pe, "ab") as f:
        f.write(b"\x00http://baseline.bad.example/c2\x00")
    (corpus / "expectations.json").write_text(json.dumps({
        "known.exe": {
            "must_contain_strings": ["http://baseline.bad.example/c2"],
            "must_match_iocs": {"urls": ["http://baseline.bad.example/c2"]},
            "min_structured_ratio": 0.0,
        },
    }))
    dest = str(tmp_path / "baseline.json")
    out = run_baseline(str(corpus), dest)
    assert len(out["samples"]) == 1
    m = out["samples"][0]
    assert m["stages"]["static"] == "static_complete"
    assert m["stages"]["disasm"] == "ok"
    assert m["functions"] >= 1
    assert m["structured_ratio"] is not None
    assert "_string_values" not in m  # internal detail not reported
    verdicts = {v["expectation"]: v["met"] for v in m["verdicts"]}
    assert verdicts["string present: http://baseline.bad.example/c2"] is True
    assert verdicts["urls ioc: http://baseline.bad.example/c2"] is True
    on_disk = json.loads(open(dest).read())
    assert on_disk["samples"][0]["name"] == "known.exe"


def test_baseline_reports_misses_honestly(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    make_min_pe(corpus / "plain.exe")
    (corpus / "expectations.json").write_text(json.dumps({
        "plain.exe": {
            "must_contain_strings": ["this-string-is-not-there"],
        },
    }))
    out = run_baseline(str(corpus), str(tmp_path / "b.json"))
    v = out["samples"][0]["verdicts"][0]
    assert v["met"] is False  # a miss is recorded as a miss

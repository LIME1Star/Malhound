"""Static capability rule matches feed hypotheses (indicator only)."""
from malhound.correlation.engine import correlate_sample
from malhound.db import Store
from malhound.samples import import_sample
from tests.test_orchestrator import make_min_pe


def _setup(tmp_path, caps):
    store = Store(tmp_path / "data")
    inv = store.create_investigation("a")
    sid = import_sample(store, inv, make_min_pe(tmp_path / "x.exe"))
    store.add_finding(sid, "rules", "capabilities",
                      {"capabilities": caps, "rules_loaded": 1})
    return store, sid


CAPS = [
    {"capability": "read PEB BeingDebugged directly",
     "namespace": "anti-analysis/anti-debugging", "attck": ["T1622"]},
    {"capability": "patch AMSI scan functions",
     "namespace": "defense-evasion/amsi", "attck": ["T1562.001"]},
    {"capability": "embedded payload recovered by trial decryption",
     "namespace": "data-manipulation/encryption", "attck": ["T1140"]},
]


def test_capabilities_become_static_indicator_hypotheses(tmp_path):
    store, sid = _setup(tmp_path, CAPS)
    correlate_sample(store, sid)
    hyp = {h["kind"]: h for h in store.hypotheses_for(sid)}
    for kind in ("possible_anti_analysis", "possible_defense_evasion",
                 "possible_embedded_payload"):
        h = hyp[kind]
        assert h["source"] == "static" and h["confidence"] == "indicator"
        dirs = {e["direction"] for e in h["evidence"]}
        assert dirs == {"supporting", "missing"}   # never confirmed statically
    store.close()


def test_recorrelation_is_stable_and_unmatched_makes_nothing(tmp_path):
    store, sid = _setup(tmp_path, CAPS)
    a = correlate_sample(store, sid)
    b = correlate_sample(store, sid)
    assert sorted(a) == sorted(b)          # unchanged evidence, no churn
    store.close()
    store, sid = _setup(tmp_path / "n", [
        {"capability": "x", "namespace": "persistence/registry",
         "attck": []}])
    correlate_sample(store, sid)
    assert not [h for h in store.hypotheses_for(sid)
                if h["kind"].startswith(("possible_anti", "possible_def",
                                         "possible_emb"))]
    store.close()

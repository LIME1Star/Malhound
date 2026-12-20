"""Cross-sample comparison tests (P10)."""
import json

import pytest

from malhound.db import Store
from malhound.correlation.sample_compare import compare_samples
from malhound.samples import import_sample
from tests.test_orchestrator import make_min_pe


@pytest.fixture()
def two_samples(tmp_path):
    store = Store(tmp_path / "data")
    inv = store.create_investigation("c")
    pa = make_min_pe(tmp_path / "a.exe")
    pb = make_min_pe(tmp_path / "b.exe")
    with open(pa, "ab") as f:
        f.write(b"\x00http://shared.bad.example/x\x00unique-string-alpha\x00")
    with open(pb, "ab") as f:
        f.write(b"\x00http://shared.bad.example/x\x00unique-string-beta\x00")
    sa = import_sample(store, inv, pa)
    sb = import_sample(store, inv, pb)
    # string artifacts (as static analysis would write them)
    (store.root / "artifacts").mkdir(exist_ok=True)
    for sid, extra in ((sa, "unique-string-alpha"),
                       (sb, "unique-string-beta")):
        (store.root / "artifacts" / f"sample-{sid}-strings.json").write_text(
            json.dumps([{"value": "http://shared.bad.example/x",
                         "offset": 1, "encoding": "ascii"},
                        {"value": extra, "offset": 2,
                         "encoding": "ascii"},
                        {"value": "tiny", "offset": 3,
                         "encoding": "ascii"}]))
    # recorded analysis output both samples share
    for sid in (sa, sb):
        store.add_finding(sid, "imports", "imported_dll",
                          {"dll": "KERNEL32.dll", "functions": []})
        store.add_finding(sid, "iocs", "static_iocs", {
            "iocs": {"urls": ["http://shared.bad.example/x"]}})
        store.add_finding(sid, "rules", "yara_matches", {
            "matches": [{"rule": "generic_mutex", "tags": []}]})
    store.add_finding(sa, "imports", "imported_dll",
                      {"dll": "WININET.dll", "functions": []})
    yield store, sa, sb
    store.close()


def test_shared_values_named_per_sample(two_samples):
    store, sa, sb = two_samples
    out = compare_samples(store, [sa, sb])
    imps = {e["value"] for e in out["shared_imports"]}
    assert imps == {"kernel32.dll"}  # wininet.dll is only on a
    strings = {e["value"] for e in out["shared_strings"]}
    assert "http://shared.bad.example/x" in strings
    assert "unique-string-alpha" not in strings  # unique to one sample
    assert "tiny" not in strings  # below min length
    urls = {e["value"] for e in out["shared_iocs"]["urls"]}
    assert urls == {"http://shared.bad.example/x"}
    rules = {e["value"] for e in out["shared_yara_rules"]}
    assert rules == {"generic_mutex"}
    assert out["string_table_missing_for"] == []
    assert any("resemblance only" in n for n in out["notes"])
    # recorded on both samples with the counterpart named
    for sid, other in ((sa, sb), (sb, sa)):
        fnd = [f for f in store.findings_for(sid, "correlation")
               if f["kind"] == "cross_sample_compare"]
        assert len(fnd) == 1
        assert fnd[0]["data"]["compared_with"] == [other]


def test_missing_string_table_is_visible(two_samples):
    store, sa, sb = two_samples
    (store.root / "artifacts" / f"sample-{sb}-strings.json").unlink()
    out = compare_samples(store, [sa, sb])
    assert out["string_table_missing_for"] == [sb]
    # shared strings now impossible; that absence is expected, not an error
    assert out["shared_strings"] == []


def test_missing_sample_raises(two_samples):
    store, sa, sb = two_samples
    with pytest.raises(KeyError):
        compare_samples(store, [sa, 424242])


def test_compare_samples_cli_by_investigation(two_samples, monkeypatch):
    store, sa, sb = two_samples
    inv_id = store.db.execute(
        "SELECT investigation_id FROM samples WHERE id=?", (sa,)
    ).fetchone()["investigation_id"]
    monkeypatch.setenv("MALHOUND_DATA", str(store.root))
    from malhound.cli import dispatch
    out = dispatch("compare_samples", {"investigation_id": inv_id})
    assert out["available"] is True
    ids = {s["id"] for s in out["comparison"]["samples"]}
    assert ids == {sa, sb}
    res = dispatch("compare_samples", {"sample_ids": [sa]})
    assert res["available"] is False


def test_string_and_ioc_matching_is_case_insensitive(two_samples):
    store, sa, sb = two_samples
    # same string, different case in each sample's table
    import json as _json
    pa = store.root / "artifacts" / f"sample-{sa}-strings.json"
    pb = store.root / "artifacts" / f"sample-{sb}-strings.json"
    pa.write_text(_json.dumps([{"value": "Global\\SharedMutex-A",
                                "offset": 1, "encoding": "ascii"}]))
    pb.write_text(_json.dumps([{"value": "global\\sharedmutex-a",
                                "offset": 1, "encoding": "ascii"}]))
    store.add_finding(sa, "iocs", "static_iocs",
                      {"iocs": {"domains": ["BadSrv.EXAMPLE"]}})
    store.add_finding(sb, "iocs", "static_iocs",
                      {"iocs": {"domains": ["badsrv.example"]}})
    out = compare_samples(store, [sa, sb])
    strings = {e["value"] for e in out["shared_strings"]}
    assert len(strings) == 1  # matched despite case; one display variant
    domains = {e["value"] for e in out["shared_iocs"]["domains"]}
    assert len(domains) == 1
    assert domains.pop() in ("BadSrv.EXAMPLE", "badsrv.example")

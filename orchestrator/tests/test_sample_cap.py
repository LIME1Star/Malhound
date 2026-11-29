"""MH1-SEC-001: sample size budget at import."""
import pytest

from malhound.db import Store
from malhound.samples import SampleTooLargeError, import_sample
from malhound import cli


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("MALHOUND_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("MALHOUND_MAX_SAMPLE_BYTES", "1024")
    return tmp_path


def test_over_cap_refused_and_not_stored(env):
    store = Store(env / "data")
    inv = store.create_investigation("c")
    big = env / "big.bin"
    big.write_bytes(b"\x00" * 1025)  # 1 byte over
    with pytest.raises(SampleTooLargeError):
        import_sample(store, inv, big)
    assert store.list_samples(inv) == []
    assert list((env / "data" / "samples").iterdir()) == []
    store.close()


def test_at_cap_imports(env):
    store = Store(env / "data")
    inv = store.create_investigation("c")
    ok = env / "ok.bin"
    ok.write_bytes(b"\x00" * 1024)
    sid = import_sample(store, inv, ok)
    assert store.get_sample(sid)["size"] == 1024
    store.close()


def test_dispatch_returns_structured_refusal(env):
    inv = cli.dispatch("create_investigation", {"name": "c"})
    inv = inv["id"] if isinstance(inv, dict) else inv
    big = env / "big.bin"
    big.write_bytes(b"\x00" * 2048)
    res = cli.dispatch("import_sample",
                       {"investigation_id": inv, "path": str(big)})
    assert res["reason"] == "sample_too_large"
    assert res["size"] == 2048 and res["cap"] == 1024

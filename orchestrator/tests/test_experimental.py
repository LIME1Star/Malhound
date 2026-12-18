"""Linux support is on by default (Dec 18, 2026): a Linux binary imported
into Malhound gets an analysis, not a refusal. The old experimental flag
survives as an explicit opt-out, and the refusal path still works when a
caller turns it off."""
import pytest

from malhound.db import Store
from malhound.experimental import DECLINED, elf_enabled
from malhound.cli import dispatch

MINIMAL_ELF = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 120


@pytest.fixture()
def no_env(monkeypatch):
    monkeypatch.delenv("MALHOUND_EXPERIMENTAL_ELF", raising=False)
    yield


def test_on_by_default(no_env):
    assert elf_enabled()
    assert elf_enabled({})
    assert elf_enabled({"sample_id": 1})


def test_payload_false_wins_over_the_environment(monkeypatch):
    monkeypatch.setenv("MALHOUND_EXPERIMENTAL_ELF", "1")
    assert elf_enabled({"experimental_elf": False}) is False


def test_payload_true_wins_over_an_opt_out(monkeypatch):
    monkeypatch.setenv("MALHOUND_EXPERIMENTAL_ELF", "0")
    assert elf_enabled({"experimental_elf": True}) is True


@pytest.mark.parametrize("value", ["0", "false", "off", "no"])
def test_env_opt_out(monkeypatch, value):
    monkeypatch.setenv("MALHOUND_EXPERIMENTAL_ELF", value)
    assert elf_enabled() is False


def test_static_analysis_parses_elf_by_default(no_env, tmp_path):
    """The whole point: no flag, no environment variable, an ELF still
    goes through the static stages."""
    d = str(tmp_path / "data")
    f = tmp_path / "tiny.elf"
    f.write_bytes(MINIMAL_ELF)
    inv = dispatch("create_investigation", {"name": "t", "data_dir": d})["id"]
    sid = dispatch("import_sample", {"investigation_id": inv,
                                     "path": str(f), "data_dir": d})["sample_id"]
    dispatch("run_static_analysis", {"sample_id": sid, "data_dir": d})
    rows = dispatch("get_findings", {"sample_id": sid, "data_dir": d})
    kinds = [r["kind"] for r in rows]
    assert "elf_structure" in kinds, kinds
    assert "unsupported_format" not in kinds, kinds
    assert any(r["kind"] == "experimental_notice" for r in rows)


def test_static_analysis_declines_when_the_caller_opts_out(no_env, tmp_path):
    d = str(tmp_path / "data")
    f = tmp_path / "tiny.elf"
    f.write_bytes(MINIMAL_ELF)
    inv = dispatch("create_investigation", {"name": "t", "data_dir": d})["id"]
    sid = dispatch("import_sample", {"investigation_id": inv,
                                     "path": str(f), "data_dir": d})["sample_id"]
    dispatch("run_static_analysis", {"sample_id": sid, "data_dir": d,
                                     "experimental_elf": False})
    rows = dispatch("get_findings", {"sample_id": sid,
                                     "stage": "structure", "data_dir": d})
    declined = [r for r in rows if r["kind"] == "unsupported_format"]
    assert declined, rows
    assert declined[0]["data"]["reason"] == DECLINED["reason"]
    assert declined[0]["data"]["detected"] == "elf"


def test_recursive_disasm_declines_elf_when_turned_off(no_env, tmp_path):
    store = Store(tmp_path / "data")
    inv = store.create_investigation("t")
    f = tmp_path / "tiny.elf"
    f.write_bytes(MINIMAL_ELF)
    from malhound.samples import import_sample
    sid = import_sample(store, inv, f)
    from malhound.cli import _job_recursive_disasm
    out = _job_recursive_disasm(store, None,
                                {"sample_id": sid, "experimental_elf": False})
    assert out["reason"] == DECLINED["reason"]
    assert out["functions"] == 0
    store.close()


def test_unpack_declines_deb_when_turned_off(no_env):
    from malhound.unpack import unpack_bytes
    deb = (b"!<arch>\n" + b"debian-binary" + b" " * 60)
    out = unpack_bytes("x.deb", deb, None, experimental_elf=False)
    assert any("turned off for this run" in l for l in out["limitations"])
    enabled = unpack_bytes("x.deb", deb, None, experimental_elf=True)
    assert not any("turned off" in l for l in enabled["limitations"])

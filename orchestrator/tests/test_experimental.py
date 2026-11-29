"""C-11: ELF/.deb support is behind the experimental flag; with the flag
off it is declined with a structured message, never silently analysed."""
import os

import pytest

from malhound.db import Store
from malhound.experimental import DECLINED, elf_enabled
from malhound.cli import dispatch
from tests.test_orchestrator import make_min_pe

MINIMAL_ELF = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 120


@pytest.fixture()
def flag_off(monkeypatch):
    monkeypatch.delenv("MALHOUND_EXPERIMENTAL_ELF", raising=False)
    yield


def test_flag_default_off(flag_off):
    assert not elf_enabled()
    assert elf_enabled({"experimental_elf": True})


def test_static_analysis_declines_elf_when_off(flag_off, tmp_path):
    d = str(tmp_path / "data")
    f = tmp_path / "tiny.elf"
    f.write_bytes(MINIMAL_ELF)
    inv = dispatch("create_investigation", {"name": "t", "data_dir": d})["id"]
    sid = dispatch("import_sample", {"investigation_id": inv,
                                     "path": str(f), "data_dir": d})["sample_id"]
    dispatch("run_static_analysis", {"sample_id": sid, "data_dir": d})
    rows = dispatch("get_findings", {"sample_id": sid,
                                     "stage": "structure", "data_dir": d})
    declined = [r for r in rows if r["kind"] == "unsupported_format"]
    assert declined, rows
    assert declined[0]["data"]["reason"] == "experimental_elf_disabled"
    assert declined[0]["data"]["detected"] == "elf"


def test_recursive_disasm_declines_elf_when_off(flag_off, tmp_path):
    store = Store(tmp_path / "data")
    inv = store.create_investigation("t")
    f = tmp_path / "tiny.elf"
    f.write_bytes(MINIMAL_ELF)
    from malhound.samples import import_sample
    sid = import_sample(store, inv, f)
    from malhound.cli import _job_recursive_disasm
    out = _job_recursive_disasm(store, None, {"sample_id": sid})
    assert out["reason"] == "experimental_elf_disabled"
    assert out["functions"] == 0
    store.close()


def test_unpack_declines_deb_when_off(flag_off, tmp_path):
    from malhound.unpack import unpack_bytes
    deb = (b"!<arch>\n" + b"debian-binary" + b" " * 60)
    out = unpack_bytes("x.deb", deb, None)
    assert "experimental" in out["tree"].get("note", "")
    assert any("experimental .deb support disabled" in l
               for l in out["limitations"])
    enabled = unpack_bytes("x.deb", deb, None, experimental_elf=True)
    assert "disabled" not in enabled["tree"].get("note", "")

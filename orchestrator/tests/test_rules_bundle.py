"""MH-008: frozen build resolved rules relative to the source tree and
shipped none. resource_root() must follow sys._MEIPASS when frozen."""
import shutil
import sys
from pathlib import Path

from malhound.cli import dispatch
from malhound.paths import resource_root
from tests.test_orchestrator import make_min_pe

REPO = Path(__file__).resolve().parents[2]
PACKAGE = Path(__file__).resolve().parents[1] / "malhound"


def _run_rules(tmp_path):
    pe = make_min_pe(tmp_path / "x.exe")
    d = str(tmp_path / "data")
    inv = dispatch("create_investigation", {"name": "t", "data_dir": d})["id"]
    sid = dispatch("import_sample", {"investigation_id": inv, "path": str(pe),
                                     "data_dir": d})["sample_id"]
    dispatch("run_static_analysis", {"sample_id": sid, "data_dir": d})
    dispatch("run_rules", {"sample_id": sid, "data_dir": d})
    rows = dispatch("get_findings", {"sample_id": sid, "stage": "rules",
                                     "data_dir": d})
    return [f for f in rows if f["kind"] == "capabilities"][-1]["data"]


def test_checkout_layout_loads_rules(tmp_path):
    # Rules live inside the package so pip installs are self-contained.
    assert resource_root() == PACKAGE
    assert _run_rules(tmp_path)["rules_loaded"] > 0


def test_frozen_layout_loads_rules_from_meipass(tmp_path, monkeypatch):
    bundle = tmp_path / "meipass"
    shutil.copytree(PACKAGE / "rules", bundle / "rules")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(bundle), raising=False)
    assert resource_root() == bundle
    assert _run_rules(tmp_path)["rules_loaded"] > 0


def test_zero_rules_is_warned_not_silent(tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(empty), raising=False)
    data = _run_rules(tmp_path)
    assert data["rules_loaded"] == 0
    assert "no rules were loaded" in data["warning"]


def test_spec_bundles_rules_dir():
    spec = (REPO / "scripts" / "malhound-orchestrator.spec").read_text()
    assert "datas=[]" not in spec and '"rules")' in spec

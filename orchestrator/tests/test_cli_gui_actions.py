"""GUI-facing read/trigger CLI actions."""
import json

import pytest

from malhound import cli
from malhound.samples import import_sample
from tests.test_orchestrator import make_min_pe, store as _store  # noqa: F401


@pytest.fixture()
def data_env(tmp_path, monkeypatch):
    monkeypatch.setenv("MALHOUND_DATA", str(tmp_path / "data"))
    return tmp_path


def test_list_samples_and_findings(data_env):
    out = cli.dispatch("create_investigation", {"name": "gui"})
    inv = out["id"] if isinstance(out, dict) else out
    pe = make_min_pe(data_env / "s.exe")
    imp = cli.dispatch("import_sample",
                       {"investigation_id": inv, "path": str(pe)})
    sid = imp["sample_id"]
    samples = cli.dispatch("list_samples", {"investigation_id": inv})
    assert len(samples) == 1 and samples[0]["id"] == sid
    cli.dispatch("run_static_analysis", {"sample_id": sid})
    findings = cli.dispatch("get_findings", {"sample_id": sid})
    assert findings
    stage = findings[0]["stage"]
    filtered = cli.dispatch("get_findings",
                            {"sample_id": sid, "stage": stage})
    assert all(f["stage"] == stage for f in filtered)


def test_run_string_decoding_without_disasm_is_honest(data_env):
    inv = cli.dispatch("create_investigation", {"name": "gui"})
    inv = inv["id"] if isinstance(inv, dict) else inv
    pe = make_min_pe(data_env / "s2.exe")
    sid = cli.dispatch("import_sample",
                       {"investigation_id": inv, "path": str(pe)})["sample_id"]
    out = cli.dispatch("run_string_decoding", {"sample_id": sid})
    assert out["xor_recovered"] >= 0
    assert out["stack_recovered"] == 0
    assert "run_disassembly" in out["stack_note"]


def test_run_string_decoding_with_disasm(data_env):
    inv = cli.dispatch("create_investigation", {"name": "gui"})
    inv = inv["id"] if isinstance(inv, dict) else inv
    pe = make_min_pe(data_env / "s3.exe")
    sid = cli.dispatch("import_sample",
                       {"investigation_id": inv, "path": str(pe)})["sample_id"]
    cli.dispatch("run_disassembly", {"sample_id": sid})
    out = cli.dispatch("run_string_decoding", {"sample_id": sid})
    assert out["stack_note"] is None
    findings = cli.dispatch("get_findings",
                            {"sample_id": sid, "stage": "strings"})
    kinds = {f["kind"] for f in findings}
    assert "xor_decode" in kinds and "stack_strings" in kinds


def test_get_cfg_absent_then_present(data_env):
    inv = cli.dispatch("create_investigation", {"name": "gui"})
    inv = inv["id"] if isinstance(inv, dict) else inv
    pe = make_min_pe(data_env / "s4.exe")
    sid = cli.dispatch("import_sample",
                       {"investigation_id": inv, "path": str(pe)})["sample_id"]
    out = cli.dispatch("get_cfg", {"sample_id": sid})
    assert out["available"] is False
    cli.dispatch("run_recursive_disasm", {"sample_id": sid})
    out = cli.dispatch("get_cfg", {"sample_id": sid})
    assert out["available"] is True
    assert "blocks" in out and "edges" in out

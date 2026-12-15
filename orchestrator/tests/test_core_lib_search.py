"""The core library must be findable from the installed Linux layout.

Regression for the packaged .deb: the sidecar lands in /usr/bin and the
core in /usr/lib/<Product>/core/, which the loader used to miss, so every
analysis job on an installed app failed with "libmalhoundcore not found".
"""
from __future__ import annotations

import sys
from pathlib import Path

from malhound import core


def _frozen_at(tmp_path: Path, monkeypatch, with_lib: bool) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "malhound-orchestrator"
    exe.write_text("")
    if with_lib:
        core_dir = tmp_path / "lib" / "MALHOUND" / "core"
        core_dir.mkdir(parents=True)
        (core_dir / "libmalhoundcore.so").write_text("")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe), raising=False)
    monkeypatch.delenv("MH_CORE_LIB", raising=False)
    return bin_dir


def test_installed_lib_dir_is_searched(tmp_path, monkeypatch):
    bin_dir = _frozen_at(tmp_path, monkeypatch, with_lib=True)
    cands = core._lib_candidates()
    wanted = (bin_dir.parent / "lib" / "MALHOUND" / "core" /
              "libmalhoundcore.so").resolve()
    assert wanted in [c.resolve() for c in cands]


def test_installed_lib_dir_precedes_the_repo_build(tmp_path, monkeypatch):
    bin_dir = _frozen_at(tmp_path, monkeypatch, with_lib=True)
    cands = [c.resolve() for c in core._lib_candidates()]
    wanted = (bin_dir.parent / "lib" / "MALHOUND" / "core" /
              "libmalhoundcore.so").resolve()
    repo_build = [c for c in cands if "core-c" in str(c)]
    assert repo_build, "the repo build path should still be a fallback"
    assert cands.index(wanted) < cands.index(repo_build[0])


def test_no_lib_dir_is_harmless(tmp_path, monkeypatch):
    _frozen_at(tmp_path, monkeypatch, with_lib=False)
    cands = core._lib_candidates()
    assert cands, "the loader still has the repo build fallbacks"


def test_other_product_dirs_are_not_searched(tmp_path, monkeypatch):
    """Only the application's own resource directory is trusted."""
    bin_dir = _frozen_at(tmp_path, monkeypatch, with_lib=True)
    other = tmp_path / "lib" / "SOMEOTHERAPP" / "core"
    other.mkdir(parents=True)
    (other / "libmalhoundcore.so").write_text("")
    cands = [c.resolve() for c in core._lib_candidates()]
    assert (other / "libmalhoundcore.so").resolve() not in cands

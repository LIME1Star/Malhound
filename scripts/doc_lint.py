#!/usr/bin/env python3
"""Doc-lint (RB-18 / G11): the claims that have contradicted the code
before, checked mechanically on every CI run.

Checks:
1. Version strings identical across tauri.conf.json, Cargo.toml,
   gui/package.json, orchestrator/pyproject.toml and the latest
   CHANGELOG heading.
2. The graph-labelling API table size quoted in README/CHANGELOG/
   USER-GUIDE equals len(malhound.graphsem._API) - the "about 400"
   drift (C-4) must not come back.
3. docs/THIRD-PARTY-LICENSES.md contains no "not checked" /
   "not audited" escape hatches (BLD-004).
4. README points CI claims at ci.yml (C-1).

Exit 0 = all checks pass; each failure prints one line.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
failures: list[str] = []


def fail(msg: str) -> None:
    failures.append(msg)


def versions() -> None:
    tauri = json.loads(
        (REPO / "gui/src-tauri/tauri.conf.json").read_text())["version"]
    cargo = re.search(
        r'^version\s*=\s*"([^"]+)"',
        (REPO / "gui/src-tauri/Cargo.toml").read_text(), re.M).group(1)
    npm = json.loads((REPO / "gui/package.json").read_text())["version"]
    py = re.search(
        r'^version\s*=\s*"([^"]+)"',
        (REPO / "orchestrator/pyproject.toml").read_text(), re.M).group(1)
    changelog = (REPO / "CHANGELOG.md").read_text()
    m = re.search(r"^##\s+\[?(\d+\.\d+\.\d+)\]?", changelog, re.M)
    head = m.group(1) if m else None
    got = {"tauri.conf.json": tauri, "Cargo.toml": cargo,
           "gui/package.json": npm, "pyproject.toml": py,
           "CHANGELOG latest": head}
    if len(set(got.values())) != 1:
        fail(f"version mismatch: {got}")


def api_table_claim() -> None:
    sys.path.insert(0, str(REPO / "orchestrator"))
    from malhound.graphsem import _API
    n = len(_API)
    for doc in ("README.md", "CHANGELOG.md", "docs/USER-GUIDE.md"):
        text = (REPO / doc).read_text()
        if "about 400" in text or "~400" in text:
            fail(f"{doc}: still claims 'about 400' API names (real: {n})")
        # only claims about the TABLE's size must match; counts of API
        # calls in a sample (166 of 190, etc.) are a different number
        for m in re.finditer(
                r"(\d{3,})[ -]entry table|table of (?:about |~)?(\d{3,})|"
                r"(\d{3,}) Windows API", text):
            quoted = next(g for g in m.groups() if g)
            if int(quoted) != n:
                fail(f"{doc}: quotes a {quoted}-entry API table "
                     f"(real table size: {n})")


def licenses_file() -> None:
    text = (REPO / "docs/THIRD-PARTY-LICENSES.md").read_text().lower()
    for phrase in ("not checked", "not audited", "not verified"):
        if phrase in text:
            fail(f"docs/THIRD-PARTY-LICENSES.md still says '{phrase}'")


def ci_claim() -> None:
    readme = (REPO / "README.md").read_text()
    if "ci.yml" not in readme:
        fail("README.md no longer references ci.yml for its CI claims")


versions()
api_table_claim()
licenses_file()
ci_claim()

if failures:
    print("DOC-LINT FAILED:")
    for f in failures:
        print(f"  {f}")
    raise SystemExit(1)
print("doc-lint passed")

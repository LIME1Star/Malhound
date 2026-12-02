#!/usr/bin/env python3
"""Third-party license gate (BLD-004).

Two inventories, one allowlist each:

1. Rust crates: resolves the FULL transitive dependency graph through
   `cargo metadata` (needs cargo on PATH; run where the Tauri shell
   builds) and reads each crate's declared license.
2. npm packages: walks gui/node_modules package.json license fields
   (needs `npm ci` to have run).

Anything outside the allowlist fails the build - a human reviews the
new component and either documents it in docs/THIRD-PARTY-LICENSES.md
or removes it. This is the mechanical half of BLD-004; the narrative
file records the manual review.

Usage: python scripts/license_report.py [--cargo] [--npm]
(both by default; each half skips with a clear message when its
prerequisite - cargo or node_modules - is absent, so the gate can run
where only one toolchain exists; CI wiring runs it where both exist.)
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

# Weak-copyleft and GPL-incompatible-for-our-use licenses are NOT in
# these lists on purpose: anything new fails the build and gets a
# documented human decision in docs/THIRD-PARTY-LICENSES.md.
RUST_ALLOW = {
    "MIT", "Apache-2.0", "ISC", "BSD-2-Clause", "BSD-3-Clause",
    "Zlib", "CC0-1.0", "Unicode-DFS-2016", "Unicode-3.0", "0BSD",
    "Unlicense", "MIT-0",
    "MPL-2.0",  # file-level copyleft; review note required in the doc
}
NPM_ALLOW = RUST_ALLOW | {"CC-BY-4.0", "Python-2.0", "MIT-0", "BlueOak-1.0.0",
                          "OFL-1.1"}  # bundled IBM Plex fonts (fontsource)


def split_expr(expr: str) -> list[str]:
    """'MIT OR Apache-2.0' -> ['MIT', 'Apache-2.0']. Handles the legacy
    slash form ('MIT/Apache-2.0', common in older crates), parentheses,
    and WITH exceptions ('Apache-2.0 WITH LLVM-exception' gates as
    Apache-2.0 - the exception only adds permissions)."""
    expr = re.sub(r"\s+WITH\s+[A-Za-z0-9.-]+", "", expr)
    parts = re.split(r"\s*(?:\bOR\b|\bAND\b|/)\s*|[()]", expr)
    return [p.strip() for p in parts if p.strip()]


def has_choice(expr: str) -> bool:
    """True when the expression offers alternatives (OR or legacy /),
    so one allowlisted branch is enough."""
    return bool(re.search(r"\bOR\b|/", expr))


def check(name: str, lic: str | None, allow: set[str],
          bad: list[str]) -> None:
    if not lic:
        bad.append(f"{name}: NO license declared")
        return
    atoms = split_expr(lic)
    unknown = [a for a in atoms if a not in allow]
    # OR (or legacy /) offers a choice: one allowlisted branch is
    # enough. AND requires every branch.
    if unknown and not (has_choice(lic) and len(unknown) < len(atoms)):
        bad.append(f"{name}: {lic} (not allowlisted: {unknown})")


def collect_components() -> list[tuple[str, str]]:
    comps: list[tuple[str, str]] = []
    if shutil.which("cargo"):
        out = subprocess.run(
            ["cargo", "metadata", "--format-version", "1",
             "--manifest-path",
             str(REPO / "gui" / "src-tauri" / "Cargo.toml")],
            capture_output=True, timeout=300)
        if out.returncode == 0:
            meta = json.loads(out.stdout.decode("utf-8", "replace"))
            for pkg in meta["packages"]:
                if pkg["name"] != "malhound":
                    comps.append((f"crate {pkg['name']} {pkg['version']}",
                                  pkg.get("license") or "UNKNOWN"))
    nm = REPO / "gui" / "node_modules"
    if nm.is_dir():
        for entry in sorted(nm.iterdir()):
            if entry.name.startswith("."):
                continue
            dirs = ([entry] if not entry.name.startswith("@")
                    else [entry / s for s in sorted(os.listdir(entry))])
            for d in dirs:
                pj = d / "package.json"
                if not pj.is_file():
                    continue
                try:
                    meta = json.loads(pj.read_text(encoding="utf-8"))
                except Exception:
                    continue
                lic = meta.get("license")
                if isinstance(lic, dict):
                    lic = lic.get("type")
                comps.append((f"npm {meta.get('name', d.name)} "
                              f"{meta.get('version', '')}",
                              str(lic or "UNKNOWN")))
    # Python deps frozen into the sidecar (versions pinned by pip at
    # freeze time; licenses recorded in docs/THIRD-PARTY-LICENSES.md).
    comps += [("python capstone", "BSD-3-Clause"),
              ("python unicorn", "GPL-2.0-only"),
              ("python pyyaml", "MIT"),
              ("python frida (optional extra, not bundled by default; "
               "wxWindows Library Licence 3.1 = LGPL-2.0+ with a "
               "linking exception)", "LGPL-2.0-or-later"),
              ("PyInstaller (build-time freezer; carries a bootloader "
               "exception permitting unrestricted frozen apps)",
               "GPL-2.0-or-later")]
    return sorted(comps)


def rust_report(bad: list[str]) -> dict[str, int]:
    if not shutil.which("cargo"):
        print("SKIP rust: cargo not on PATH")
        return {}
    # Bytes, decoded as UTF-8 ourselves: with text=True a Windows
    # runner decodes cargo's output as cp1252 and crashes on UTF-8
    # bytes (observed in CI).
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1",
         "--manifest-path", str(REPO / "gui" / "src-tauri" / "Cargo.toml")],
        capture_output=True, timeout=300)
    if out.returncode != 0:
        bad.append("cargo metadata failed: "
                   + out.stderr.decode("utf-8", "replace")[:300])
        return {}
    meta = json.loads(out.stdout.decode("utf-8", "replace"))
    counts: dict[str, int] = {}
    for pkg in meta["packages"]:
        if pkg["name"] == "malhound":
            continue  # our own crate
        lic = pkg.get("license") or ""
        counts[lic] = counts.get(lic, 0) + 1
        check(f"crate {pkg['name']} {pkg['version']}", lic or None,
              RUST_ALLOW, bad)
    return counts


def npm_report(bad: list[str]) -> dict[str, int]:
    nm = REPO / "gui" / "node_modules"
    if not nm.is_dir():
        print("SKIP npm: gui/node_modules absent (run npm ci first)")
        return {}
    counts: dict[str, int] = {}
    for entry in sorted(nm.iterdir()):
        if entry.name.startswith("."):
            continue
        dirs = ([entry] if not entry.name.startswith("@")
                else [entry / s for s in sorted(os.listdir(entry))])
        for d in dirs:
            pj = d / "package.json"
            if not pj.is_file():
                continue
            try:
                meta = json.loads(pj.read_text(encoding="utf-8"))
            except Exception:
                continue
            lic = meta.get("license")
            if isinstance(lic, dict):  # legacy {type: ...} form
                lic = lic.get("type")
            lic = lic or (meta.get("licenses") or [{}])
            if isinstance(lic, list):
                lic = " OR ".join(
                    l.get("type", "") if isinstance(l, dict) else str(l)
                    for l in lic)
            counts[str(lic)] = counts.get(str(lic), 0) + 1
            check(f"npm {meta.get('name', d.name)}", str(lic) or None,
                  NPM_ALLOW, bad)
    return counts


# spdx.org itself has no plain-text page for the GPL family; the SPDX
# license-list-data repo carries canonical texts for every id.
TEXT_URL = {
    g: f"https://raw.githubusercontent.com/spdx/license-list-data/main/"
       f"text/{g}.txt"
    for g in ("GPL-2.0-only", "GPL-2.0-or-later", "LGPL-2.0-or-later")
}


def spdx_text(lic: str) -> str:
    """Full license text fetched at generation time (the CI runner has
    network). Dual expressions fetch each branch."""
    import urllib.request
    texts = []
    for atom in split_expr(lic):
        url = TEXT_URL.get(atom, f"https://spdx.org/licenses/{atom}.txt")
        try:
            with urllib.request.urlopen(url, timeout=20) as r:
                texts.append(f"--- {atom} ({url}) ---\n"
                             + r.read().decode(errors="replace"))
        except Exception as exc:
            texts.append(f"--- {atom} ---\n(text fetch failed: {exc}; "
                         f"see https://spdx.org/licenses/{atom}.html)")
    return "\n".join(texts)


def emit_notices(path: Path, components: list[tuple[str, str]]) -> None:
    """components: (name, license) pairs, sorted. Writes a notices file
    with the full text of each distinct license (fetched from SPDX)."""
    lines = ["Third-party notices for MALHOUND",
             "Generated by scripts/license_report.py at build time.", ""]
    distinct = sorted({lic for _, lic in components})
    lines.append("## Components")
    for name, lic in components:
        lines.append(f"- {name}: {lic}")
    lines.append("")
    lines.append("## License texts")
    for lic in distinct:
        lines.append("")
        lines.append(f"### {lic}")
        lines.append(spdx_text(lic))
    path.write_text("\n".join(lines), encoding="utf-8")
    print(f"notices written to {path}")


def main() -> int:
    emit = None
    args = sys.argv[1:]
    if "--emit" in args:
        i = args.index("--emit")
        emit = Path(args[i + 1])
        del args[i:i + 2]
    bad: list[str] = []
    rust = rust_report(bad)
    npm = npm_report(bad)
    if rust:
        total = sum(rust.values())
        print(f"rust crates: {total} "
              f"({', '.join(f'{k} x{v}' for k, v in sorted(rust.items()))})")
    if emit:
        emit_notices(emit, collect_components())
    if npm:
        total = sum(npm.values())
        print(f"npm packages: {total} "
              f"({', '.join(f'{k} x{v}' for k, v in sorted(npm.items()))})")
    if bad:
        print("\nLICENSE GATE FAILED:")
        for b in bad:
            print(f"  {b}")
        return 1
    print("license gate passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

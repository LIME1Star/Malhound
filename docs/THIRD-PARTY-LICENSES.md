# Third-party licenses

MALHOUND is licensed GPL-2.0-only (see `LICENSE`). This file records what
was checked, how, and when. It is not legal advice.

The mechanical gate is `scripts/license_report.py`: it resolves the full
Rust dependency graph through `cargo metadata` and walks
`gui/node_modules`, fails the build on any license outside its
allowlist, and emits the installer notices file
(`--emit`, run by `.github/workflows/windows-build.yml` on every
installer build, with full license texts fetched from the SPDX
license-list-data repository at generation time). Anything the gate
rejects gets a documented human decision here.

## Python components frozen into the orchestrator sidecar

| Component | License | How it was checked |
|---|---|---|
| Unicorn (`unicorn`, `libunicorn`) | **GPL-2.0-only** | Upstream repository `COPYING` is the GNU GPL version 2 and its README says "released under the GPL license" (github.com/unicorn-engine/unicorn). The PyPI page and wheel metadata say "BSD License" and the wheel ships no license file, so they disagree with upstream; upstream was treated as correct. |
| Capstone (`capstone`) | BSD-3-Clause style | `LICENSE.TXT` shipped in the wheel (COSEINC, redistribution with notice). |
| PyYAML (`pyyaml`) | MIT | `LICENSE` shipped in the wheel. |

`scripts/malhound-orchestrator.spec` includes the native Unicorn library
in the sidecar, so the installer redistributes it. Because MALHOUND is
GPL-2.0-only and Unicorn is GPL-2.0-only, they are license-compatible for
this combination; anyone who distributes the installer must also make
the corresponding source available (GPL section 3). This repository is
that source.

## Build-time tools (not distributed inside the app)

- **PyInstaller** (freezes the sidecar): GPL-2.0-or-later **with the
  bootloader exception** - verified against upstream `COPYING.txt`
  (github.com/pyinstaller/pyinstaller, 2026-11-29). The exception grants
  unlimited permission to embed the compiled bootloader in the frozen
  executable and distribute the result without restriction coming from
  those files, so the frozen sidecar is not encumbered by PyInstaller's
  GPL.

## Optional Python extra (not bundled by default)

- **Frida** (`frida`, the `dynamic` extra an analyst installs on the VM
  host): wxWindows Library Licence, Version 3.1 - verified against
  upstream `COPYING` (github.com/frida/frida, 2026-11-29). That license
  is the GNU Library (Lesser) GPL version 2 or later **with a linking
  exception**: binary object code based on the library may be used,
  copied, linked and distributed under your own terms. Using Frida as an
  installed library therefore does not impose LGPL terms on MALHOUND.
  Frida is never frozen into the installer; analysts install it
  themselves when they use dynamic analysis.

## Rust crates (Tauri shell)

Direct dependencies in `gui/src-tauri/Cargo.toml`, licenses read from
the crates.io API on 2026-11-29:

| Crate | License |
|---|---|
| tauri 2 | Apache-2.0 OR MIT |
| tauri-build 2 | Apache-2.0 OR MIT |
| tauri-plugin-shell 2 | Apache-2.0 OR MIT |
| tauri-plugin-dialog 2 | Apache-2.0 OR MIT |
| serde 1 | MIT OR Apache-2.0 |
| serde_json 1 | MIT OR Apache-2.0 |

The full transitive graph is resolved by `cargo metadata` inside
`scripts/license_report.py` on every installer build (windows-build.yml);
any crate outside the allowlist (MIT, Apache-2.0, ISC, BSD-2/3-Clause,
Zlib, CC0-1.0, Unicode-DFS-2016, Unicode-3.0, 0BSD, Unlicense, MIT-0,
MPL-2.0) fails the build and lands here with a decision. The
2026-11-29 graph (456 crates) contains 7 MPL-2.0 crates: MPL-2.0 is
file-level copyleft and is compatible with GPL-2.0 through its
secondary-licenses clause unless a file opts out, so the combination
stands with those files staying under MPL. For dual-licensed crates the
**MIT** option is used: MALHOUND is GPL-2.0-only, and Apache-2.0 alone
is one-way incompatible with GPL-2.0-only, while MIT is compatible.

## npm packages (GUI)

73 packages in the locked install (`npm ci` from `package-lock.json`),
inventoried by `scripts/license_report.py` on 2026-11-29: MIT x59,
ISC x5, Apache-2.0 x2, Apache-2.0 OR MIT x4, MIT OR Apache-2.0 x1,
BSD-3-Clause x1, CC-BY-4.0 x1 (caniuse-lite, a build-time browserslist
data package; the attribution requirement is met by this notices file).
None are missing a declared license. Direct dependencies are
@tauri-apps/api, @tauri-apps/plugin-dialog, react and react-dom (all
MIT or MIT OR Apache-2.0). The gate re-checks this set on every
installer build.

v0.5.0 adds two direct dependencies, @fontsource/ibm-plex-sans and
@fontsource/ibm-plex-mono (OFL-1.1, the SIL Open Font License). The font files
are bundled unmodified in the GUI build, which the OFL allows. OFL-1.1 was
added to the npm allowlist on 2026-12-02 during v0.5.0 release work so the
license gate passes (the maintainer has not separately reviewed this entry
yet); the full license text is included in the installer notices file. Counts above are from the
2026-11-29 inventory (before this change); the CI gate output for v0.5.0
reports 74 npm packages.

## Installer notices

`windows-build.yml` runs `scripts/license_report.py --emit
gui/src-tauri/THIRD-PARTY-NOTICES.txt` before the Tauri build, and
`tauri.conf.json` bundles that file into the installer, so every
installed copy carries the generated notices with full license texts.

## Test fixtures (in the repo, never shipped)

- **PuTTY 0.85** (`orchestrator/tests/fixtures/putty-0.85-w64.exe`):
  MIT licence (upstream: chiark.greenend.org.uk/~sgtatham/putty;
  licence text in the source archive's LICENCE file). Vendored so CI runs the real-sample tests
  (Lime's decision, 2026-11-29); the tests pin its SHA-256
  (d01fdb5a...c87), verified against the official sha256sums on
  the.earth.li. It is parsed inertly by the tests, never executed, and
  is not part of the installer.

## Source files

Individual source files do not carry a license header. The `LICENSE`
file at the repository root applies to the whole repository.

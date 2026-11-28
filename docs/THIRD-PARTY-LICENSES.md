# Third-party licenses

MALHOUND is licensed GPL-2.0-only (see `LICENSE`). This file records what was actually checked. It is not legal advice.

## Bundled in the Windows installer (frozen orchestrator sidecar)

| Component | License | How it was checked |
|---|---|---|
| Unicorn (`unicorn` 2.1.4, `libunicorn`) | **GPL-2.0** | Upstream repository `COPYING` is the GNU GPL version 2, and its README says "released under the GPL license" (github.com/unicorn-engine/unicorn). The PyPI page and the wheel metadata say "BSD License" and the wheel contains no license file, so they disagree with upstream. Upstream was treated as correct. |
| Capstone (`capstone` 5.0.9) | BSD-3-Clause style | `LICENSE.TXT` shipped in the wheel (COSEINC, redistribution with notice). |
| PyYAML (`pyyaml` 6.0.4) | MIT | `LICENSE` shipped in the wheel. |

`scripts/malhound-orchestrator.spec` includes the native Unicorn library in the sidecar, so the installer redistributes it.

Because MALHOUND is GPL-2.0-only and Unicorn is GPL-2.0, they are license-compatible for this combination. Anyone who distributes the installer must also make the corresponding source available (GPL section 3). This repository is that source.

## Not bundled by default

- Frida (`frida`, optional `dynamic` extra): license not checked here.

## Not audited

Rust crates used by the Tauri shell (Tauri is documented upstream as MIT or Apache-2.0; Apache-2.0 alone is not compatible with GPL-2.0-only, so the MIT option applies), npm packages in `gui/`, and PyInstaller (used at build time). These have not been audited. Run a license scan before a wider release.

## Source files

Individual source files do not carry a license header. The `LICENSE` file at the repository root applies to the whole repository.

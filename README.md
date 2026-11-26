# MALHOUND

**Hunt the behavior. Understand the binary.**

MALHOUND is a GUI-first, local-first malware reverse-engineering and
behavioral-analysis workstation for Windows PE files, built to the PRD in
`docs/PRD.md`.

> MALHOUND is an analysis tool, not an antivirus. It presents evidence and
> hypotheses with their sources and limitations; it never presents heuristic
> indicators as proof of malicious behavior.

## Architecture

| Layer | Tech | Responsibility |
| --- | --- | --- |
| `core-c/` | C17 | Defensive PE parsing, binary structures, low-level inspection. Exposes a C ABI consumed by the orchestrator. No dynamic execution, ever. |
| `orchestrator/` | Python 3.10+ | Analysis-job management, hashing, strings, entropy, disassembly (Capstone), correlation, evidence normalization, dynamic-analysis control (Frida, isolated VM only), report generation, SQLite persistence. |
| `gui/` | React + TypeScript on Tauri | The analyst workstation: 8 workspaces. No binary-analysis logic in the frontend. |
| `storage/` | SQLite + filesystem | Investigations DB and filesystem-backed sample/artifact store. Originals are immutable. |

## Product principles

Evidence over assumptions. Explainable analysis over opaque scores. Safe
execution over convenience. Useful depth over feature count. Analyst control
over automatic conclusions. Local-first handling of sensitive samples. Clear
limitations over false confidence.

## Safety invariants (enforced in code)

1. Importing a sample never executes it.
2. Dynamic execution happens only inside a configured, verified, isolated
   Windows VM. If isolation cannot be verified, launch is refused.
3. Shared folders and shared clipboard are required to be disabled; networking
   is disabled by default.
4. Samples and investigation data are never uploaded to external services.
5. Missing telemetry is never presented as evidence that behavior did not
   occur.

## Build

```sh
# C core + tests
cmake -S core-c -B core-c/build && cmake --build core-c/build
ctest --test-dir core-c/build

# Orchestrator
pip install -e orchestrator[dev]
pytest orchestrator/tests

# GUI (requires a Rust toolchain for the Tauri shell)
cd gui && npm install && npm run tauri dev
```

## Repo layout

```
core-c/         C17 analysis core (libmalhoundcore)
orchestrator/   Python orchestration package (malhound)
gui/            React/TypeScript GUI + Tauri shell
docs/           PRD and design notes
storage/        Default local data directory (git-ignored)
```

# MALHOUND user guide

## Install

Windows: run `MALHOUND_<version>_x64-setup.exe` (NSIS installer from a
GitHub release), then launch MALHOUND from the Start menu. The
installer is unsigned for now - SmartScreen will warn until a signing
certificate is arranged.

From source (development):

- `core-c/` - C core, built with CMake (`libmalhoundcore`).
- `orchestrator/` - Python 3 analysis stack
  (`python -m malhound.cli ...`, or the frozen sidecar in the app).
- `gui/` - Tauri + React shell (`npm run build`, `npm run tauri dev`).

## The data directory

All state lives in one directory (default `~/.malhound`, override with
`MALHOUND_DATA`): `malhound.db` (investigations, findings, notes,
jobs), `samples/` (imported binaries, named by SHA-256), `artifacts/`
(JSON artifacts per sample), `rules/` (your YARA/capa rules).

## Workspaces

- **Investigation Home** - investigations, samples, analysis status
  board (which stages produced results, which failed), jobs,
  hypotheses, cross-sample comparison.
- **Code workspace** - per-sample disassembly: function list, listing
  with cross-references, graph view, pseudo-C tab, address notes
  (comment / label / bookmark). A `label` note at a function's entry
  renames it across the workspace.
- **Runtime workspace** - dynamic runs per sample, VM profiles,
  isolation preflight, run diff (compare two runs: common behaviors,
  only-A, only-B, argument differences).
- **Report workspace** - HTML/JSON report preview and export.

## Typical flow

1. Create an investigation, import samples (bytes are hashed and
   stored; duplicates in one investigation are refused).
2. Run static analysis: structure, strings, IOCs, entropy, deep PE,
   encoded-string recovery, disassembly (linear + recursive descent),
   pseudo-C, rules. Every stage records a finding, including failure.
3. (Optional, needs your VM) create a VM profile, pass the isolation
   preflight, start a run. Events are collected from the guest and
   labeled with collection gaps.
4. Compare samples on Investigation Home; diff runs in the Runtime
   workspace; annotate, label and bookmark in the Code workspace.
5. Export the report. Sections are split between tool-generated
   observations and analyst-authored conclusions; failed or missing
   stages are listed explicitly.
6. Save the project as a portable file (samples + findings + notes +
   hypotheses) and reopen it anywhere - nothing is recomputed on
   import, the record is restored as-is.

## Limitations (read these)

- Disassembly is static: packed samples show the packer, not the
  payload. The unpack stage covers specific packer families only and
  says so when it gives up.
- Pseudo-C has no type recovery; values are unknown-width integers.
  Control-flow structuring covers if/else (nested, multi-block),
  early returns, while and do-while loops; other shapes stay as
  assembly comment lines and are never guessed.
- Function boundaries are heuristic (call targets + prologue scan).
- Cross-sample comparison shows resemblance, not relatedness.
- Dynamic analysis is only as good as the VM you bring; see
  `docs/SAFETY.md`.

## Measuring accuracy yourself

`run_baseline` (orchestrator action) runs the static pipeline over a
corpus directory and records per-sample stage status, indicator
counts, and the pseudo-C structuring ratio, plus pass/miss verdicts
against an optional `expectations.json`. See
`orchestrator/malhound/baseline.py` for the format.

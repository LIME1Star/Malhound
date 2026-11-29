# MALHOUND v1.0.0 roadmap

Agreed with the project owner (2026-11-26). v1.0.0 means seven things,
ordered here after the priority list he set earlier (P1 dynamic core
through P10 cross-sample comparison). His standing steer holds: dynamic
analysis is bring-your-own-VM - MALHOUND never ships or requires its own
VM; the analyst points it at their own isolated VirtualBox guest and the
isolation gate decides.

Honest-status rule for every line: `done` means tested here and on the
real target environment; `implemented, untested on a real VM` (or real
Windows, real sample) means the code is written and covered by tests
with fakes/fixtures but has never met the real thing. Nothing is called
done until it is.

## M1 - Dynamic analysis proven on real VMs (from P1, P2, P5)

The Frida guest agent, event collection, artifact fetch and memory
analysis exist and are integration-tested with fakes. The isolation
gate, lifecycle and stop-run artifact collection are implemented,
untested on a real VM.

- [ ] Run the full pipeline on a real Windows guest: gate checks for
      real (snapshot restore, clipboard/drag-and-drop off, no shared
      folders, contained network), sample delivery, collection, stop.
- [ ] Prove guest artifact collection end to end: guest agent writes
      the manifest, stop_run pulls dumps, memory analysis and YARA
      findings land, runtime IOC extraction works on real events.
- [ ] Verify the gate fails closed on real misconfigurations (NAT
      without opt-in, shared clipboard, missing snapshot).
- [ ] Setup wizard walkthrough on a real host, from profile creation to
      first green preflight.

Blocked on: a machine with VirtualBox and a Windows guest (the owner
brings this).

## M2 - Desktop app on real Windows, tested installer (from P4)

The windows-build CI is green: MSVC core build, frozen sidecar smoke
test (7/7 on the runner), NSIS bundle, draft release with
MALHOUND_0.2.5_x64-setup.exe (the installer name follows tauri.conf.json; the 0.1.0 build was 19.5 MiB). The app itself has never been
launched on a real Windows machine - no display existed anywhere in the
pipeline.

- [ ] First launch on the owner's machine: shell starts, sidecar
      spawns, investigation flow works end to end.
- [ ] Fix whatever the first real launch surfaces.
- [ ] Signed installer (needs a code-signing certificate - owner
      decision; unsigned SmartScreen warning is documented until then).
- [ ] Installer smoke checklist: install, launch, analyze a sample,
      report export, uninstall.

## M3 - Pseudo-C that structures most functions on real samples

Stage 1 (straight-line + calls) and stage 2 exist. Stage 2 now does
region structuring over the CFG: if/else diamonds (nested, multi-block
arms), early-return guards and single-header while loops, matched via
post-dominator analysis with strict single-entry and no-indirect-exit
guards; everything else keeps stage-1 lines. Progress on the current
real sample: 2 of 125 functions structured -> 44 of 110 non-thunk functions (40%, strict, goto not counted),
measured 2026-11-26; conditions lift on 735 of 842 conditional heads.
Two builder bugs this exposed were fixed first: mid-block branch
targets now split blocks, and duplicate edges are gone.

- [x] Multi-block arm matching: linear chains inside an arm collapse
      into the arm instead of rejecting the shape.
- [x] Nested diamonds and early-return guards.
- [x] if-without-else, do-while (for-loops still open).
- [~] Jump tables surface as switch comments (full switch structuring still open).
- [ ] Quality bar: structure a majority of functions on each
      known-sample baseline binary (M6), measured and reported per
      sample, not asserted. The measured baselines live in
      ACCURACY-BASELINE.md (an earlier "57%" figure quoted here was
      inflated and has been removed; see C-3).

## M4 - Full IDA-style GUI (from P7, P8, P10)

Disassembly view with address notes and the Pseudocode tab exist. The
run-diff and sample-compare backends (diff_runs, compare_samples)
exist with tests; both GUI views now exist as well (run diff in the
Runtime workspace, cross-sample compare on Investigation Home, fixture
previews fx-rundiff/fx-compare).

- [x] Run diff view: pick two runs, see common/only-A/only-B behaviors
      and argument diffs.
- [x] Sample compare view: shared imports, strings, IOCs, rule hits
      with per-sample attribution.
- [x] Graph view: CFG rendering per function (layout rewritten in 0.2.0).
- [x] Graph readability for non-experts (0.2.5): plain titles, overview, call graph tab, legend. Measured and known gaps in CHANGELOG.
- [x] Xrefs: to/from per address from the CFG and call edges.
- [x] Persistent rename and comments on addresses, functions and
      findings, stored per project.
- [ ] Runtime timeline view polish (exists, needs the P8/P10 siblings
      to feel complete).

## M5 - Saveable projects and report export (PRD 12, 14)

Investigations persist in the orchestrator store already; HTML/JSON
report export exists.

- [x] Project files: save/load a named project (samples, findings,
      notes, renames, run state) as a portable file.
- [x] Report export with the full evidence set: IOCs (static, runtime,
      dump), YARA matches, capabilities, timeline, hypotheses with
      analyst-confirmed state.
- [x] Round-trip test: export, reopen, verify nothing lost.

## M6 - Known-sample accuracy baseline

The honesty rules are the product's spine: indicators are never proof,
failed stages are shown, hypotheses stay proposed until confirmed.
What is missing is the measured baseline.

- [ ] A fixed corpus of known samples (with licenses/permission to
      store) plus the current real sample.
- [x] Scripted baseline run: every stage's output recorded per sample.
- [ ] Accuracy report: what MALHOUND detects on each sample vs. what
      is true of it, with confidence labels on every claim, checked
      into docs/ and re-run on changes that touch analysis.

## M7 - Docs, safety warnings, rules/plugin path (from P9)

- [x] User docs: install, VM setup wizard guide, each workspace,
      report reading, limitations.
- [x] Safety warnings in-app and in docs: what MALHOUND never does
      (host execution), what the analyst must guarantee (their VM's
      isolation), how indicators differ from proof.
- [x] Rules path documented: dropping .yar/.yaml files into rules/,
      extra_rule_paths, what a match means.
- [x] Plugin API sketch: orchestrator actions as the stable surface,
      frozen-sidecar protocol documented.

## Sequencing

Work that needs no real VM starts first: M4's missing views and M3's
quality work (started 2026-11-26), then M5's project save/load and M6
baseline scripting. M1 and M2's real-machine steps wait on the owner's
hardware; everything they need is already built and labeled.

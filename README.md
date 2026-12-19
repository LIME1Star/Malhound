# Malhound

<p align="center">
  <img src="docs/assets/brand/banner-dark.png" alt="MALHOUND: Malware Reverse-Engineering and Behavioral Analysis" width="820">
</p>

<p align="center">
  <b>A desktop workbench for static reverse engineering of Windows PE files, Linux ELF binaries and .deb packages, built around one question: what can this binary do, and what is the evidence?</b>
</p>

<p align="center">
  <a href="https://github.com/LIME1Star/Malhound/actions/workflows/windows-build.yml"><img alt="Windows build" src="https://github.com/LIME1Star/Malhound/actions/workflows/windows-build.yml/badge.svg"></a>
  <img alt="License: GPL-2.0-only" src="https://img.shields.io/badge/license-GPL--2.0--only-blue">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-blue">
  <img alt="Analysis: static only on the host" src="https://img.shields.io/badge/analysis-static%20only%20on%20host-informational">
  <img alt="Status: early" src="https://img.shields.io/badge/status-early-orange">
</p>

<p align="center">
  <a href="#status-and-limitations-read-this-first">Status</a> ·
  <a href="#what-it-does">Features</a> ·
  <a href="#what-080-changed">0.8.0</a> ·
  <a href="#build-run-test">Build</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#safety">Safety</a> ·
  <a href="docs/USER-GUIDE.md">User guide</a> ·
  <a href="docs/ACCURACY-BASELINE.md">Accuracy</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <img src="docs/assets/demo.gif" alt="Screen recording of the MALHOUND GUI: launch animation, disassembly, control-flow graph, call graph, pseudocode, evidence explorer, switch from light to dark theme" width="900"><br>
  <sub>Real GUI, real analysis output of an unknown PE (sha256 starts <code>eceb2f25</code>), driven by a browser script. It opens with the launch animation, runs in the default light theme and ends by switching to dark. The recording predates the 0.7.0 icon pack, so its tabs and chips are the older look; the stills further down are current. This is the web build of the GUI in headless Chrome, not the installed desktop app. An MP4 of the same recording is at <a href="docs/assets/demo.mp4">docs/assets/demo.mp4</a>. See <a href="#screenshots">Screenshots</a>.</sub>
</p>

MALHOUND parses a sample, disassembles it, lifts it to pseudo-C, and draws control-flow and call graphs with plain-language labels (recursive descent on x86 and x86-64; a linear sweep on ARM, AArch64 and MIPS). Every label says whether it is observed, inferred or unknown, and shows the evidence behind it. Indicators (URLs, IPs, rule matches) are reported as indicators, never as proof. It is an analysis tool, not an antivirus.

## Status and limitations (read this first)

Early software with one author. The current release is [v0.8.0](https://github.com/LIME1Star/Malhound/releases/tag/malhound-v0.8.0), pre-1.0. It is published as a normal release; 0.6.0 was marked pre-release and 0.8.0 supersedes 0.7.0. What is and is not established:

- **Static analysis only on the host.** MALHOUND does not run a sample on your CPU. One feature emulates decode stubs in a sandboxed CPU emulator. See [Safety](#safety).
- **Accuracy is not established.** Detection rate and IOC precision/recall have not been measured against a known-malware corpus. The baseline (measured for 0.6.0 and unchanged in 0.7.0) covers eight benign files (seven small launcher executables and PuTTY) and measures false positives and indicator noise only; it cannot establish malware detection. See [docs/ACCURACY-BASELINE.md](docs/ACCURACY-BASELINE.md). After filtering, benign PuTTY still produces 1 URL, 4 email-like strings, 4 domains and 18 filenames. These are indicators from a benign program, not evidence of malware.
- **Pseudo-C is weak.** Strict structuring (a `goto` does not count as structure) fully structures 54.3% of PuTTY functions (1473 of 2715, measured 2026-12-14; 36.1% was the 0.5.0 figure). No type recovery. Code that does not fit a known shape stays as `goto` or assembly comments. The second sample quoted in earlier versions of this file is not in the repository, so that figure cannot be reproduced; see [docs/ACCURACY-BASELINE.md](docs/ACCURACY-BASELINE.md).
- **Graph labels say how they were established, and they are still partial.** Every call records how its target was found (`iat`, `thunk`, `register-inferred`), and a label can never be stronger than the weakest call under it. Blocks that claimed `observed` while holding a call nothing resolved statically went from 817 to 0 on the benign corpus and PuTTY 0.85; five invariants are checked by `scripts/label_invariants.py`, run by hand against a CFG artifact, with the result recorded in `docs/baseline/label-invariants.json`. Function ownership now comes from reachability instead of address proximity (491 of 57,808 blocks moved on PuTTY). What has not changed: the behavior table is 333 Windows API names matched exactly, 87% of API calls in the unknown PE (166 of 190) and 76% in PuTTY (704 of 931) map to a behavior, calls through registers are counted but never named (96 and 1457), and most calls between functions inside a sample are unnamed. In a self-check on 5 functions per sample, only 2 of 5 got a concrete purpose. No non-expert has tested whether the graph is understandable on its own.
- **A behavior label shows capability, not intent.** A benign program that calls a debugger-check API gets the same label as malware.
- **The call graph is bounded; the Listing is not.** The graph view loads a summary, one selection of functions, and one block's instructions when you open it: 582 KB + 6 KB + 2 KB on the Notepad++ 8.9.9.1 sample, against a 184 MB artifact. The whole recovered call graph (11,735 functions, 30,240 calls) is 3.3 MB and is offered as an option. The Listing pane is not bounded: opening it still loads the entire CFG artifact, 181,908,391 bytes on that sample. That is the next thing to fix, not something this release solved.
- **Dynamic analysis is untested on a real VM.** The Frida-based collection, isolation checks and artifact fetch are covered by tests with fakes and have never run against a real Windows guest.
- **The 0.8.0 installers are built, and have never been run.** The Windows NSIS installer, the Debian `.deb` and the AppImage are attached to the [v0.8.0 release](https://github.com/LIME1Star/Malhound/releases/tag/malhound-v0.8.0); each file's size and sha256 are on the release page. CI built them from the release's own commit and smoke-tested the frozen orchestrator on the runner, not the installed app. The Windows installer has never been run on a real Windows machine, by the author or by CI. The AppImage launches and draws the app window under headless X on the CI runner, and that launch is screenshotted as part of the build, but nobody has clicked through the window on a real Linux desktop and the native file picker is untested there. The installers are unsigned, so SmartScreen will warn on first run. The GUI was checked as a web page in headless Chrome, in both themes, not as the installed app.
- **The interface is tested in the browser, not in the app.** The 0.7.0 look comes from a supplied visual pack: 25 icons on the workspace tabs and toolbar, six evidence badges at 16/20/24 px replacing the old chips, and the pack's motion (two loops, two one-shot trail states, a launch sequence) wired where those states occur, with `prefers-reduced-motion` honoured. All of it was checked in the web build in headless Chrome, light and dark, and the stills below were captured from it; only the demo recording at the top predates the pack. Two defects in the pack are worked around in code rather than fixed in the pack: its reduced-motion Lottie files render as nothing, and `cancel` and `error` were the same glyph, so `error` keeps the pack's mark and `cancel` is a bare cross. The app has seven evidence states and the pack has six: `needs_investigation` used to be drawn as PROPOSED and now takes the unknown channel with its own label.
- **No known-sample corpus.** No malware is stored in this repository, so there is no regression suite against real families.
- **Function boundaries are heuristic.** Packed samples show the packer, not the payload.

## Screenshots

Every image is the web build of the real GUI in headless Chrome at 1440x900, loaded with real MALHOUND output for `corpus/benign/distlib-w64.exe`, a benign sample shipped in this repository: 19 findings from a static-only pass, no hypotheses and no dynamic run, because no VM run has been done. Nothing is mocked, and no image comes from the installed desktop app, which was not run. A preview harness answers the GUI's own requests from the analysis database the app writes, so the numbers, addresses and labels are the product's own answers. Light is the default theme; the title bar has a toggle, and each screen below is shown in both themes.

| | |
|---|---|
| ![Investigation home, light theme](docs/assets/screenshots/home-light.png) | ![Investigation home, dark theme](docs/assets/screenshots/home-dark.png) |
| Investigation home, light theme: the sample's stage badges, the two gaps the pipeline reports, and no hypotheses to review. | The same screen in the dark theme. |
| ![Binary explorer, light theme](docs/assets/screenshots/binary-explorer-light.png) | ![Binary explorer, dark theme](docs/assets/screenshots/binary-explorer-dark.png) |
| Binary explorer: per-section entropy against the file's own 6.07, with the note that entropy is an indicator, not proof. | The same screen in the dark theme. |
| ![Disassembly with control-flow graph, light theme](docs/assets/screenshots/behavior-graph-light.png) | ![Disassembly with control-flow graph, dark theme](docs/assets/screenshots/behavior-graph-dark.png) |
| Disassembly listing with the control-flow graph of an 8-block function. Every node carries its evidence state as a badge: colour, border pattern and glyph together, so state does not depend on colour alone. | The same screen in the dark theme. |
| ![Pseudo-C, light theme](docs/assets/screenshots/pseudocode-light.png) | ![Pseudo-C, dark theme](docs/assets/screenshots/pseudocode-dark.png) |
| Pseudo-C for the same function. Structure it could not recover stays an assembly comment rather than a guessed construct. | The same screen in the dark theme. |
| ![Behavioral analysis, light theme](docs/assets/screenshots/behavioral-analysis-light.png) | ![Behavioral analysis, dark theme](docs/assets/screenshots/behavioral-analysis-dark.png) |
| Behavioral analysis. This sample produces no hypotheses, so the screen says so and shows the static capability indicators and rule matches underneath. Capability matches are indicators from rules, not observed behavior. | The same screen in the dark theme. |
| ![Evidence explorer, light theme](docs/assets/screenshots/evidence-explorer-light.png) | ![Evidence explorer, dark theme](docs/assets/screenshots/evidence-explorer-dark.png) |
| Evidence explorer: all 19 findings, each with the stage that produced it and its timestamp. | The same screen in the dark theme. |
| ![Call graph with evidence badges, light theme](docs/assets/screenshots/call-graph-badges-light.png) | ![Call graph with evidence badges, dark theme](docs/assets/screenshots/call-graph-badges-dark.png) |
| Call graph two hops from the selected function. Observed nodes are solid, inferred nodes dashed, Windows API nodes drawn as dashed boxes, and each node shows its evidence badge. | The same screen in the dark theme. |
| ![Workspace tabs with pack icons, light theme](docs/assets/screenshots/workspace-tabs-light.png) | ![Workspace tabs with pack icons, dark theme](docs/assets/screenshots/workspace-tabs-dark.png) |
| The 0.7.0 workspace tabs and toolbar, with the pack's icons. | The same strip in the dark theme. |

There is no timeline screenshot and no dynamic-analysis recording. They need a real run in a VM, which has not been done. The timeline code is covered by unit tests only.

## What it does

Checked by tests in this repository, on Linux, unless marked otherwise.

- **PE parsing** in a C17 core: headers, sections, imports, exports, entropy, anomalies.
- **Strings and IOC candidates**, including some encoded strings. Candidates only.
- **Recursive disassembly** (Capstone) with a CFG, function boundaries, jump tables and a coverage figure.
- **Pseudo-C lifting** with `if/else`, `while`, `do-while`, early returns, `&&`/`||` contraction and labelled `goto`.
- **Readable graphs**: plain titles with observed/inferred/unknown badges and an evidence panel, overview mode for functions over 25 blocks, routed edges (seeded geometry test shows no forward edge passes behind a node), minimap and legend. An unresolved call is drawn on the node itself rather than only in the panel.
- **A call graph you choose the size of**: the selected function, its callers and its callees, behaviour-bearing callees first, at 4 to 100 functions (default 12), with a caption that states what was left out. An opt-in Entire graph shows every recovered function and every resolved direct call. Instructions arrive per node when you open it, never with the graph.
- **Rules**: a small YARA-like and capa-like rule engine with default rules in [`orchestrator/malhound/rules/`](orchestrator/malhound/rules). A match is an indicator.
- **Decode-stub emulation** with Unicorn (capped, analyst-triggered; see [Safety](#safety)).
- **Linux binaries** (ELF and `.deb`), on by default: ELF header, segments, sections, needed libraries, dynamic imports and exports, per-section entropy, anomalies, strings and IOCs, disassembly for x86, x86-64, ARM, AArch64 and MIPS, PLT-named calls, capability indicators, a recursive-descent control-flow graph for x86 and x86-64 (ARM and MIPS keep the linear sweep) and heuristic pseudo-C. `.deb` packages are opened in memory, including the zstd-compressed members Debian 12 and Ubuntu 22.04+ ship, so control metadata and install scripts are read. This is still the least proven part of the tool: no accuracy measurement against known ELF malware, no hostile-input corpus, no YARA rules for ELF, and the app window has only ever been started headless in CI, never on a real Linux desktop. Opt out with `MALHOUND_EXPERIMENTAL_ELF=0`.
- **Interface**: brand design tokens (light default, dark alternate, toggle in the title bar, choice kept in the browser's localStorage), IBM Plex Sans and Mono bundled, icons and six evidence badges from the visual pack, each badge carrying colour, border pattern and glyph so it survives greyscale, and a launch sequence of about 2 s (skippable, skipped entirely when the OS asks for reduced motion). Checked in the web build only.
- **Investigations, annotations, hypotheses and reports** stored in SQLite.
- **Dynamic analysis** with Frida in a VM you provide: implemented, untested on a real VM.

## What 0.8.0 changed

Linux support is the release. Numbers below are measured on a Linux machine through the product's own pipeline, not with test doubles.

- **ELF and `.deb` analysis is on by default.** It used to sit behind `MALHOUND_EXPERIMENTAL_ELF`, which nothing in the app ever set, so a packaged Linux build refused every Linux binary it was given. The static pipeline also ignored the per-request ELF flag; it honours it now. Opt out with `MALHOUND_EXPERIMENTAL_ELF=0`.
- **A recursive-descent control-flow graph for ELF x86 and x86-64**, reusing the PE path's own `CFGBuilder`. It is seeded from the entry point, the declared function symbols and the PLT stubs, then from call targets that descent did not reach (labelled as heuristic), and it carries symbol names, PLT names, named GOT/PLT calls and both reachability measures. On `/usr/bin/ls`: 252 functions, 3,543 blocks, 6,149 edges, 81.3% of executable bytes reached from a function entry, in 0.6 s. The linear sweep claimed 274 functions and 100% because it counted data in executable sections as code.
- **`.deb` members compressed with zstd open** (the Debian 12 and Ubuntu 22.04+ layout) through the system libzstd, so a modern package's control fields, install scripts and bundled binary are actually read.
- **Pseudo-C on large ELF files no longer hangs.** A whole-sample lift stops at 300 functions and reports `lifted` / `total` / `capped`; opening one function is never capped. `/bin/bash` whole-sample pseudo-C now answers in about 5 s instead of not finishing.
- **The Call graph tab no longer opens a Linux binary on its entry thunk**, which has no call edges and left every ELF on a one-node graph. It anchors on the function with the most resolved call edges and says which rule it used.
- **Linux packaging**: a Debian `.deb`, an Arch `PKGBUILD` and an AppImage, all built and smoke-tested on CI, and the `.eh_frame` cap raised from 20,000 to 100,000 entries so an 11.5 MB Rust multicall binary is not cut short.

Still open: nobody has clicked through the app window on a real Linux desktop (it starts and renders headless in CI), ARM and MIPS keep the linear sweep, there is no ELF accuracy measurement and no YARA rules for ELF, and the CI jobs that failed on the previous commits failed on GitHub runner network and checkout errors, not on code.

## What 0.7.0 changed

The numbers below are measured on the benign corpus and PuTTY 0.85, and on Notepad++ 8.9.9.1 x64 (8,594,928 bytes, 11,735 functions, 186,369 blocks) as a large real-world sample. None of it is an accuracy claim.

- **Labels carry their basis.** A label is never stronger than the calls under it. 817 blocks labelled `observed` while holding an unresolved call became 0, and five invariants now report 0 violations on the corpus and PuTTY. On PuTTY, 30 blocks that mix a resolved API call with an unresolved one keep their true title and are marked `completeness: partial`.
- **Ownership comes from reachability**, not from the nearest function start: 491 of 57,808 PuTTY blocks moved. `docs/baseline/ownership-vs-pdata.json` compares the result against the x64 `.pdata` table as a second opinion, and says why agreement there would not have proved anything either way.
- **Signed and unsigned comparisons are distinguishable.** `jb/jbe/ja/jae` render with a `/* unsigned */` marker; 5,045 PuTTY comparisons carry it.
- **The graph opens instead of dying.** On the Notepad++ sample the viewer used to be handed a 184 MB artifact and the preview was killed. It now loads a 582 KB summary, a 6 KB selection at 12 functions, and a 2 KB block detail when a node is opened. The selection and the detail each carry a 40,000,000-byte cap, the three together are held to one 40,000,000-byte budget, and over it the answer is an explicit refusal that names each part's size rather than a truncation. The whole recovered call graph is 3.3 MB and is an option.
- **The interface came from the visual pack**, described under [Status and limitations](#status-and-limitations-read-this-first).
- **An ordinal-only import crashed the rule scanner** on a real binary; that is fixed and covered by a test.

## Architecture

```mermaid
flowchart LR
  subgraph App["Desktop app (Tauri)"]
    GUI["GUI: React + TypeScript<br/>8 workspaces, no analysis logic"]
    Shell["Tauri shell (Rust)"]
  end
  Side["Orchestrator sidecar<br/>Python, JSON in / JSON out"]
  Core["libmalhoundcore<br/>C17 PE parser"]
  DB[("SQLite + artifact files<br/>MALHOUND_DATA")]
  VM["Your isolated VM<br/>Frida agent (untested on real VM)"]
  GUI -- "invoke: action + JSON" --> Shell
  Shell -- "stdin / stdout" --> Side
  Side -- "ctypes C ABI" --> Core
  Side --> DB
  Side -. "dynamic runs only" .-> VM
```

| Layer | Tech | Role |
|---|---|---|
| [`core-c/`](core-c) | C17 | PE parsing behind a C ABI (`libmalhoundcore`). |
| [`orchestrator/`](orchestrator) | Python 3.10+ | Analysis jobs, strings, IOCs, disassembly, pseudo-C, graph labels, rules, correlation, reports, dynamic-analysis control. |
| [`gui/`](gui) | React, TypeScript, Tauri | 8 workspaces. Graph layout, grouping and call-graph code are pure TypeScript with node tests. |
| [`orchestrator/malhound/rules/`](orchestrator/malhound/rules) | YAML, YARA-like | Default capability and indicator rules (inside the package, so pip installs and the frozen sidecar ship them). |
| [`docs/`](docs) | Markdown | PRD, user guide, safety contract, accuracy baseline, roadmap. |

Analysis is a set of separate actions on one sample. Only the dependency drawn below is enforced; the rest can run in any order, and a stage that did not run is shown as not run.

```mermaid
flowchart LR
  I[import_sample] --> S["run_static_analysis<br/>run_deep_pe, run_unpack,<br/>run_rules, run_string_decoding,<br/>correlate"]
  I --> D[run_disassembly]
  I --> R["run_recursive_disasm<br/>CFG + graph labels"]
  D -- "needs the listing" --> P["run_pseudoc<br/>uses the CFG if present"]
  R -.-> P
```

The GUI talks to the orchestrator through `orchestrator_call` (Tauri command), which forwards `action` plus a JSON payload to the sidecar. The same actions work from a terminal: `python -m malhound.cli call <action> '<json>'`.

## Build, run, test

Verified on Linux (Ubuntu, Python 3.10, Node 22) from a fresh clone. Needs CMake, a C compiler, Python 3.10+ and Node.

```sh
# C core and its test
cmake -S core-c -B core-c/build && cmake --build core-c/build
ctest --test-dir core-c/build

# Orchestrator (use a virtualenv)
python3 -m venv .venv && . .venv/bin/activate
pip install -e "orchestrator[dev]"
pytest orchestrator/tests

# GUI: build and unit tests
cd gui && npm ci && npm run build
npm run test:layout && npm run test:timeline && npm run test:graphlabel \
  && npm run test:graphgroup && npm run test:jobs && npm run test:callgraph
npx tsc src/lib/evidence.ts --rootDir src --outDir .test-build \
  --module es2022 --target es2022 --moduleResolution bundler --skipLibCheck
node --test tests/evidence.test.mjs
```

Analyse a sample from the command line. Data goes to `MALHOUND_DATA`, not your home folder:

```sh
export MALHOUND_DATA=/tmp/mh-data
python -m malhound.cli call create_investigation '{"name":"demo"}'
python -m malhound.cli call import_sample '{"investigation_id":1,"path":"/path/to/sample.exe"}'
python -m malhound.cli call run_recursive_disasm '{"sample_id":1}'
```

Not verified here: `npm run tauri dev` (needs a Rust toolchain and the Tauri platform libraries) and the Windows installer. Every push to main runs the full Python test suite (with capstone and unicorn installed, so nothing skips) and the C core ctest suite on Linux and Windows, plus a Linux ASan/UBSan ctest build and the serve-mode smoke test, in [ci.yml](.github/workflows/ci.yml). The Windows installer build and packaging live in [windows-build.yml](.github/workflows/windows-build.yml). The `core-c` Debug build enables ASan and UBSan; the default build type is Release.

Installers: `MALHOUND_0.8.0_x64-setup.exe` (Windows, NSIS), `MALHOUND_0.8.0_amd64.deb` (Debian/Ubuntu) and an `.AppImage` are attached to the [v0.8.0 release](https://github.com/LIME1Star/Malhound/releases/tag/malhound-v0.8.0); each file's size and sha256 are on the release page. CI built them from the release's own commit and smoke-tested the frozen orchestrator on the runner, not the installed app: the Windows installer has never been run on a real Windows machine, by the author or by CI, and the Linux desktop window has never been launched on a Linux desktop. They are unsigned, so SmartScreen will warn on first run. The 0.7.0 installer is still on the [v0.7.0 release](https://github.com/LIME1Star/Malhound/releases/tag/malhound-v0.7.0) and predates everything in [What 0.8.0 changed](#what-080-changed). Full third-party license notices are bundled inside the install.

## Configuration

- `MALHOUND_DATA`: where the database and artifacts are written.
- `MH_CORE_LIB`: path to `libmalhoundcore` if it is not found automatically (needed when using a Debug core build with sanitizers).
- Dynamic analysis uses a VM profile you create in the app. See [docs/USER-GUIDE.md](docs/USER-GUIDE.md) and [docs/SAFETY.md](docs/SAFETY.md).

## Safety

- Importing and analysing a sample parses bytes. The sample is not loaded or run by the operating system.
- One feature does run sample instructions: decode-stub emulation uses the Unicorn CPU emulator inside the orchestrator process. It has instruction-count and wall-clock caps, no host syscalls and no host memory access, and it stops at API calls and unknown memory. It runs only when the analyst asks for it. Emulation is not byte parsing, so know that it exists.
- Dynamic analysis runs the sample for real inside a VM that you provide. MALHOUND checks what it can see (clean snapshot, clipboard and shared folders off, contained networking) and records what it checked. It cannot verify your network isolation. That is your responsibility. See [docs/SAFETY.md](docs/SAFETY.md).
- Samples and results are not uploaded anywhere.
- Handle samples as hostile files: keep them out of folders scanned by preview handlers or indexers, and out of any location your security tools would execute from.
- Do not commit malware to a fork of this repository.

## Repository layout

```
core-c/         C17 PE-parsing core and its test
orchestrator/   Python package (malhound) and tests
gui/            React/TypeScript GUI and Tauri shell
orchestrator/malhound/rules/   Default capability and indicator rules
docs/           PRD, user guide, safety, accuracy baseline, roadmap, assets
scripts/        Helper scripts (for example m7_check.py)
```

## Roadmap

See [docs/ROADMAP-v1.0.0.md](docs/ROADMAP-v1.0.0.md). The first items are proving dynamic analysis on a real VM and a tested installer on real Windows. Nothing there is promised until it is tested.

## Contributing

No contribution process is set up yet.

## License

GPL-2.0-only. The full text is in [LICENSE](LICENSE). The Windows installer bundles Unicorn, which is GPL-2.0 upstream, so the installer is distributed under GPL-2.0 terms and this repository is its corresponding source. Third-party licenses, and what was and was not checked, are in [docs/THIRD-PARTY-LICENSES.md](docs/THIRD-PARTY-LICENSES.md).

## Acknowledgments

Built on [Capstone](https://www.capstone-engine.org/) (disassembly, BSD), [Unicorn](https://www.unicorn-engine.org/) (emulation, GPL-2.0), [PyYAML](https://pyyaml.org/) (MIT), [Frida](https://frida.re/) (optional dynamic collection) and [Tauri](https://tauri.app/). Tested against a public build of [PuTTY](https://www.chiark.greenend.org.uk/~sgtatham/putty/). Logo and brand sheet: provided by the project owner; source files for the brand crops are in `docs/assets/brand/`.

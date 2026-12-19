# Changelog

## Unreleased

- **The AppImage carries update information, with its `.zsync` beside it.** Tauri's bundler writes an AppImage with none, so AppImageUpdate had nothing to update from (the AppImage catalog's check on 0.8.0 reported exactly that). The Linux build now re-packs the bundle with `appimagetool -u` (`scripts/embed_appimage_update_info.sh`), which writes the update information into the runtime and produces the `.zsync` delta file; both are uploaded together, and the re-packed file is the one the headless launch check runs against. The update information points at `gh-releases-zsync|LIME1Star|Malhound|latest|MALHOUND_*_amd64.AppImage.zsync`, so the `.zsync` has to be published on the release next to the AppImage for updates to resolve.
- **The README's first heading is the project name.** The AppImage catalog's checker took the first heading, `Status and limitations (read this first)`, as the application's name. The limitations section is unchanged and still near the top; it just is not the heading the README opens with.
- **The repository no longer carries a second, stale copy of the engine.** `orchestrator/build/lib/malhound/` was a `setup.py build` output that was committed once and then drifted: 45 files of an older engine, importing nothing and imported by nothing. Removed, and `orchestrator/build/` is ignored so a local build cannot commit itself again.
- **A run made without a VM says so.** The smoke-test provider (`MALHOUND_SMOKE_FAKE_VM=1`, used by the packaging smoke test) reports the isolation checks it was given, not ones a hypervisor answered. Every report it builds now carries `"scripted": true` with a note saying no VM was contacted and nothing was executed, and the Runtime Analysis run row shows a `scripted` chip beside the status. A scripted run can no longer be read as a real one; `orchestrator/tests/test_scripted_provider.py` pins it.
- **No internal audit ids in user-facing text.** The import button's tooltip ended in `(MH1-GUI-003)`; the ticket stays in the code comments where it is useful.
- **The Tauri shell's header no longer claims it was never compiled.** It said the file had not been compile-checked because the build host had no Rust toolchain. The Windows and Linux workflows have compiled and bundled it since 0.8.0, so the note now says that instead.
- **The Python package declares its project URLs** (homepage, repository, issues, changelog) in `pyproject.toml`.

## 0.8.0

Linux support is the release. ELF and `.deb` analysis is on by default, the ELF control-flow graph is a real recursive-descent pass instead of a linear sweep, and the Linux app builds and packages as a Debian `.deb`, an Arch package and an AppImage.

Measured on a Linux machine through the product's own pipeline, not with test doubles:

- `/usr/bin/ls` (stripped PIE): 252 functions, 3,543 basic blocks and 6,149 edges from recursive descent, 81.3% of executable bytes reached from a function entry, graph in 0.6 s. The linear sweep reported 274 functions and 100% coverage because it counted data inside executable sections as code; the lower reach figure is the honest one.
- `/bin/bash`: 2,408 functions, 43,937 blocks, 10.8 s for disassembly plus CFG. Pseudo-C lifts the first 300 of 2,272 functions and says so in the answer.
- Ubuntu 26.04's `/bin/ls` (uutils coreutils, an 11.5 MB Rust multicall binary): parsed in about 15 s after the `.eh_frame` cap went from 20,000 to 100,000 entries.
- A `.deb` built with `dpkg-deb`: control fields parsed, `postinst` flagged with download, persistence and encoded-exec indicators, and the ELF inside `data.tar.zst` analysed.

What changed:

- **ELF and `.deb` analysis is on by default.** It used to sit behind `MALHOUND_EXPERIMENTAL_ELF`, which nothing in the app ever set, so a packaged Linux build refused every Linux binary it was given. Opt out with `MALHOUND_EXPERIMENTAL_ELF=0`.
- **The static pipeline honours the per-request ELF flag.** It ignored it while every other job honoured it, so a caller that explicitly asked for ELF analysis still got the refusal.
- **`.deb` members compressed with zstd open** (the layout Debian 12 and Ubuntu 22.04+ ship), through the system libzstd via ctypes, with the size cap enforced mid-stream. No new dependency.
- **A recursive-descent CFG for ELF x86 and x86-64**, reusing the PE path's own `CFGBuilder` over an ELF image. It is seeded from the entry point, the declared function symbols and the PLT stubs, then from the linear sweep's call targets that descent did not reach (labelled as heuristic). It carries the evidence the linear artifact had: symbol names, PLT names, named GOT/PLT calls on instructions and blocks, and both reachability measures the report prints. ARM and MIPS still use the linear sweep.
- **Pseudo-C on large ELF files no longer hangs.** A whole-sample lift stops at 300 functions and reports `lifted` / `total` / `capped`; opening a single function is never capped. The stage-1 fallback stopped rescanning the whole listing once per function, which was quadratic.
- **The Call graph tab no longer opens a Linux binary on its entry thunk.** An ELF artifact's first function is the file's entry thunk, which has no call edges, so every Linux binary opened on one node. The view anchors on the function with the most resolved call edges and reports which rule it used.
- **Tests**: 476 Python tests (was 455), the C core `ctest` suite, the serve-mode smoke test and 50 GUI tests. A new test file pins the recursive ELF pass, the pseudo-C cap and the call-graph focus rule.

Not verified in this release: the AppImage starts and renders the app window under headless X on the CI runner, with the launch screenshotted as build evidence, but nobody has clicked through that window on a real Linux desktop, so the native file picker and the interactive paths are untested there. There is no ELF accuracy measurement and no YARA rules for ELF. The installers are unsigned, and the Windows installer has never been run on a real Windows machine. `docs/ACCURACY-BASELINE.md` still covers the eight-file benign corpus only.

## 0.7.0

- GUI identity from the supplied visual pack, on a branch, not released. The eight workspace tabs and the utility toolbar now use the pack's 25 icons (24x24, 1.5px stroke, square caps, mitred joins), generated into `gui/src/generated/visual-assets.ts` by `gui/scripts/gen_visual_assets.py`, which also refuses a pack whose light and dark files differ in geometry. One icon in the pack was not used as delivered: `cancel` and `error` were the same circle-and-cross at two radii, so `error` keeps the pack's glyph and `cancel` is the bare cross from the same grammar (see `gui/src/assets/visual-pack/README.md`). Disclosure carets stay local, because the pack has no caret and its `expand`/`collapse` are corner arrows, not carets.
- Evidence badges: the six pack states at 16, 20 and 24px replace the ad-hoc `.ev` chips. Each badge carries hue, border pattern and glyph at once, and keeps its label, so it survives greyscale. Graph nodes carry the badge inside the node next to the confidence word instead of colour alone. Colours come from the existing `--ev-*` tokens: identical to the pack's hues in dark, the contrast-safe darkened versions in light, because the pack's raw hues are 2.4:1 on the light ground.
- The pack's six states do not cover the app's seven. Hypothesis states are `proposed`, `confirmed`, `rejected` and `needs_investigation` (`orchestrator/malhound/db.py`); the last had no badge and used to render as PROPOSED, which claimed a candidate explanation existed. It is mapped explicitly onto the `unknown` channel with its own label, in `gui/src/lib/evidence.ts`, and `gui/tests/evidence.test.mjs` pins the mapping so a new state cannot borrow another state's badge.
- Motion: the pack's `analysing` and `casting` compositions play through lottie-web (light build, +134 kB gzipped) in the toolbar while an action runs and while a node's instructions are being fetched; `trail-found` and `trail-lost` play once in the graph's instruction header; node focus, panel change and theme interpolation use the pack's CSS primitives at 120/140/200 ms; the splash runs the pack's launch sequence (240 ms field, 660 ms wordmark, 800 ms scent trail) in place of the old letter-by-letter wordmark and full-width sweep. `prefers-reduced-motion` uses the pack's one-frame files and disables the CSS primitives, and the splash is skipped entirely.
- Two defects in the pack's reduced-motion Lottie files, worked around in `gui/src/motion.tsx` and reported rather than edited into the pack: they are written with `op = 1` on a `0` start frame, which lottie-web renders as an empty timeline (every path with no `d`), and their positions are single-keyframe animated properties, which lottie resolves to -999999 and hides. Widening the end frame by one and flattening one-keyframe properties draws the frame the files actually contain, with no motion added.

Call-graph viewer, so a large binary's graph opens instead of dying. Measured on the same Notepad++ 8.9.9.1 sample (8,594,928 bytes, 11,735 functions, 186,369 blocks).

- The viewer no longer receives the whole CFG. On that sample the artifact is 181,908,391 bytes; the graph tab now loads a summary (582,429 bytes) plus one selection (6,350 bytes at 12 functions), and one block's instructions (2,106 bytes for the entry block) only when a node is opened. Every answer is capped at 40,000,000 serialized bytes, and the combined summary + selection + open detail budget is enforced in one place (`bundle_view` in `orchestrator/malhound/callgraphview.py`) with an explicit refusal that names each part's size rather than truncating.
- The call graph is a selection by default: the chosen function, its callers and its callees, with behaviour-bearing callees drawn first. The count is the user's choice (4 to 100 functions, default 12), the caption states what was left out, and the warning beside the picker says a larger selection takes longer to load.
- An opt-in Entire graph returns every recovered function and every resolved direct call: 11,735 functions and 30,240 calls, 3,268,933 bytes on this sample. It is complete at the function-and-call level and says in its own note that it carries no blocks or instruction text. The canvas draws a bounded window around the selected function, so another function picked in the list moves the window to it.
- Instructions are fetched per node, on demand, and never carried with the graph. A slow answer for one node cannot appear under another: the panel clears per request and applies a response only for the block still pending.
- A preview harness (`gui/scripts/preview_live.py`, `gui/scripts/make_fixture.py`) renders these states from real data for screenshots, and a fixture that answers `get_cfg` with an error proves the graph path never requests the full artifact.

Graph evidence and ownership repairs from the decision report, on a branch, not released. Measured on the benign corpus and PuTTY 0.85; internal consistency checks, not accuracy or detection measurements.

- Graph labels carry their basis. Each call records how its target was established (`iat`, `thunk`, `register-inferred`), and a block or function label is never stronger than the calls it rests on. A block whose only call is unresolved now reads "Calls something not resolved statically" with confidence `unknown` instead of "Calls another function in this program" with `observed`. On the corpus and PuTTY, 817 blocks were labelled `observed` while holding an unresolved call; that count is now 0, and 30 PuTTY blocks that mix a resolved API call with an unresolved one keep their true title and are marked `completeness: partial` with the unresolved call sites listed.
- Function summaries say how far a helper is: "Calls helper functions that use: ... (nearest helper 2 hops away)", with `hops` recorded. A function with no recovered blocks reads "Not analysed: no basic blocks were recovered for this function" instead of "No recognised system behavior".
- Function ownership is computed from reachability instead of address proximity. Blocks are assigned to the function whose entry reaches them without crossing another function's entry; 491 of 57,808 blocks moved, and a block no entry reaches keeps the nearest-start owner and is counted in a limitation. Structural facts (`is_entry`, `is_loop_head`, `is_decision`, `ends_with_return`) are recorded on every block, so label precedence never loses information.
- `scripts/label_invariants.py` checks five invariants over a CFG artifact and the committed `docs/baseline/label-invariants.json` records the result: 0 violations of all five on the 7 analysable corpus files and PuTTY.
- Schema migrations run in an explicit `BEGIN IMMEDIATE` transaction, so an interrupted migration rolls back completely instead of leaving ALTERs applied under an old `user_version`.
- A block that contains a call the static pass could not name now shows that on the node itself, as a red `N calls not resolved` line under its title, without opening the evidence panel. The default keeps the block's structural role as the title (`Decision: ...`, `Loop start: ...`, `Return to caller`, `Function start`) and states the gap on the status line; `MH_LABEL_PRECEDENCE=call` gives the unresolved call the headline instead. Screenshots of both on the same function are in the pull request discussion; the default is the one that keeps both facts legible.
- A comparison now says which comparison the branch made. `jl/jle/jg/jge` (signed, SF vs OF) render as `< <= > >=`, which is what C means by those operators on an int; `jb/jbe/ja/jae` (unsigned, CF) render the same operator followed by `/* unsigned */`. Before, both rendered identically, so a reader could not tell `cmp eax,ecx; jl` from `cmp eax,ecx; jb`. On PuTTY 5,045 comparisons now carry the marker. Equality tests (`je/jne`, and `test a,a` with `ja/jbe`) carry no marker because signedness does not change their meaning. Negation keeps the marker when it flips the operator.
- `scripts/run_static_report.py` runs the product's own pipeline headless on one file (static stages, CFG + labels, listing, pseudo-C, rules) and prints what each stage reported, so a single-sample demonstration can be reproduced exactly instead of described.
- `orchestrator/tests/fixtures/ownership_fixture.c` plus `tests/test_ownership_fixture.py`: a PE whose function boundaries are declared rather than inferred, hand-assembled in a hand-built PE because this environment has no PE cross-compiler (`objcopy -O pei-x86-64` produces a PE with no entry point and 0x200-byte sections, which decodes to two blocks of garbage and proves nothing). The fixture encodes the two hard ownership cases: a block that sits above another function's start but is reached only from its own function, and a tail reached from both entries. Both are asserted, so ownership is now checked against known boundaries and not only against reachability or `.pdata`.
- `scripts/relabel_cfg.py` recomputes the labels of an existing CFG artifact without repeating the disassembly, which is how the two precedence renderings above were produced from one identical CFG.
- `scripts/ownership_vs_pdata.py` compares block ownership against the x64 `.pdata` unwind table as an independent second opinion, and `docs/baseline/ownership-vs-pdata.json` records it. Read it carefully: `.pdata` is compiler-emitted metadata, not ground truth, and the nearest-start rule this work replaced was address-interval based, so it agreed with `.pdata` by construction (PuTTY 4 of 34,519 blocks, 0.012%). The reachability rule disagrees on 36 of 34,519 (0.10%), all where control flow crosses a `.pdata` boundary. That rise is expected and is not evidence either way; the internal invariant (every block reachable from its owner's entry) is what moved from 440 violations to 0.
- Pseudo-C structuring on PuTTY is unchanged by the ownership repair: strict structuring 54.3% (1473 of 2715 real functions), explicit gotos 13,249 to 13,258, asm branch comments 1,132 to 1,116.
- A failed graph-label stage is recorded as a `graph_labels` finding and listed in the artifact's limitations, and the audit reports `disasm` as `ran_declined` when the CFG produced no coverage instead of counting an empty CFG as a finished stage.

## 0.6.0 (release candidate, pre-release)

Release candidate. Measured on the benign corpus and PuTTY 0.85 only. Numbers and limits are in `docs/ACCURACY-BASELINE.md`. Nothing here was run on a real Windows machine. GUI changes were checked in the web build in headless Chrome (light theme), not in the Tauri desktop app.

- Accuracy baseline: 8-file benign corpus, false-positive measurement per file (rule hits, IOC counts), `scripts/run_baseline.py`.
- IOC noise: certificate-table values, XML namespaces, SSH algorithm names, version-number quads and RFC 2606 placeholders are filtered and logged. 140 candidates on the 8 benign files before, 53 after.
- Rule indicators that fire on benign software (3 of them) now carry a weak-indicator flag with measured prevalence.
- Pseudo-C: r8-r15 sub-registers and indexed memory in conditions, self-looping blocks as do-while (a self-loop could lose its back edge before), direct jmp out of a function as a tail call, while loops with break/continue edges (single exit only) structured as break/continue. PuTTY strict structuring 35.0% to 54.3%; explicit gotos 13368 to 13249 (176 breaks, 95 continues).
- Pseudo-C readability package: calls through the import table are named (`CoUninitialize();  /* ole32.dll */`), `lea` without a size prefix lifts (stack refs to `&var_NN`, rip-relative to a named global, address arithmetic to a C expression), `setcc` lifts to `dst = (<cond>) ? 1 : 0` from the preceding flag setter, negated relational conditions flip (`!(a == b)` becomes `a != b`), and stack-canary plus prologue/epilogue push-pop runs collapse to summary comments that name every register involved. Measured on PuTTY 0.85 w64: asm comments 55,443 to 29,325; unresolved indirect-call comments 2,732 to 1,761 (971 calls named through the IAT); negated conditions 4,525 to 1,348. Gotos unchanged (15,994 before and after); structuring logic untouched.
- Graph: inferred function summaries through helpers, register calls resolved through one dominating import load, tail jumps as call edges, entry-point path list in the Call graph tab.
- GUI: the Call graph pane no longer scrolls its header text, entry-path list and legend out of view when it centers the focused function; the graph has its own horizontal scroller.
- ARM64 (and any non-x86) PEs are now declined with an explicit limitation in both disassemblers and the emulator; before, they were silently decoded as x86/x64 garbage.
- Docs: `RULES-AND-PLUGINS.md` now states that yaralite/capalite are subsets, what they parse, and that real YARA/capa rules are not accepted silently.


## 0.5.0 (pre-1.0, visual identity)

This release changes how MALHOUND looks. It does not change analysis behaviour, and no analysis feature was added or removed. The new look was checked in the web build of the GUI in headless Chrome only. The Tauri desktop app and the Windows installer were not launched by the author.

New
- Brand kit v2.0 design tokens (`tokens.css`) drive every surface, text, border and syntax colour. About 60 hardcoded colours in the old stylesheet were moved to tokens. IBM Plex Sans and Mono are bundled.
- Brand layer: title bar and tab chrome, buttons, chips, home banner, and contour, hatch and grid textures made from SVG and CSS.
- Five evidence states (observed, inferred, confirmed, proposed, rejected) are drawn with colour, border style and a glyph, so they do not depend on colour alone.
- Light theme is now the default, with a dark alternate and a toggle in the title bar. The choice is stored in the browser's localStorage. The kit only defines dark, so the light accent colours are the author's own darkened derivation.
- Launch animation of about 2.2 s: the wolf is drawn in with traced outlines, the wordmark tracks in, an amber line sweeps, then it fades into the app, over dimmed planet artwork from the kit. Skip with a click, Esc, Space or Enter. It is not shown when the OS asks for reduced motion. The wolf outlines were traced from the PNG, so they are slightly angular.
- The HTML report export uses the brand palette (CSS only, no data or logic change).
- README: new screenshots and demo recording of the new look.

Known gaps
- The Runtime Analysis, Control Flow and Call graph tabs were not inspected in the light theme. Control Flow and Call graph use a few fixed colours that are untested on white.
- The exported report HTML is still dark only.
- The wolf is the earlier smooth artwork, not the kit's faceted wolf. In light surfaces it is inverted by a CSS filter. The planet artwork is a soft crop of a JPEG.
- The launch animation delays use of the app by about 2 s unless skipped. Timings were measured on a dev server in headless Chrome, not in the desktop shell.
- Everything under 0.4.0 "Known gaps" still applies: unsigned and untested Windows installer, dynamic analysis never run on a real VM.

## 0.4.0 (pre-1.0, static-analysis depth)

Goal of this release: make the static pipeline reproduce what a manual reverse-engineering pass found on one unknown x64 loader. It is a pre-1.0 release. Everything below was checked on that one sample plus synthetic tests (346 Python tests), not on a range of malware.

New
- Static trial decryption (blobscan): windowed entropy regions, key-candidate pairing and RC4/XOR trial decryption with prefix screening. Findings are labeled "recovered by trial decryption (static)". Only hashes of the key, blob and payload are stored, never the bytes. Nothing is executed.
- Stager settings read from the decrypted payload by instruction pattern: C2 host and port, HTTPS flag, certificate-error flag, URI, user agent, retry count and delay. These appear in a separate, labeled report table. The parser knows the Metasploit reverse_http x64 layout only; other layouts return fewer fields, never guessed ones.
- 12 capability rules (Early Bird APC, thread hijack, hollowing, anti-debug, sandbox checks, analysis-tool blacklist, ETW/AMSI/unhook, embedded blob, ROR-13 API hashing, wininet stager) and one YARA rule. These are static indicators, not proof of behavior.
- Capability matches feed anti-analysis, defense-evasion and embedded-payload hypotheses in the correlation engine.
- Disassembly seeds function starts from the x64 .pdata table.
- Report: capability section, trial-decryption section, clickable evidence references in the GUI, contradicting-evidence rows with a hook-active check, correlation scoped to a single dynamic run.

Fixes
- The audit's dynamic_evidence count included static and correlation runs and could report "present" without any dynamic run. It now counts dynamic runs only.
- IOCs: GCC bug-report boilerplate (gcc.gnu.org) is filtered, listed with its reason. A cluster of 5 or more analysis-tool names is reported as "Process names the sample looks for", not as dropped filenames.

Known gaps
- Trial decryption needs the key next to the blob and an RC4 or XOR scheme. Other ciphers are not tried.
- String extraction still produces artifacts (for example "sadvapi32.dll") and an analysis-tool name with a space was not matched.
- Rules are a small demonstration set. Hypotheses are indicators, not detections or verdicts.
- Dynamic analysis has still never run against a real VirtualBox guest (verified against fakes only).
- The installer is unsigned (SmartScreen will warn) and has not been tested on a clean Windows 10/11 machine or VM.

## 0.3.0 (pre-1.0 audit-hardening release)

This release applies an external technical audit of the whole stack (42 commits). It is not the 1.0 release: dynamic analysis and the installer have not yet been validated on a real Windows machine.

Fixes
- Dynamic analysis events are now persisted when running through the app (they were silently lost before). Isolation is re-verified on the running guest before any sample enters it; drift after snapshot restore now refuses the run. Runs record their collection gaps instead of reading as "nothing happened".
- Schema versioning with automatic backup before migration; newer databases are refused.
- Findings belong to analysis runs; re-analysis supersedes instead of duplicating.
- Project export/import is atomic and lossless; shared sample blobs are reference-counted; a cross-thread SQLite race was fixed.
- Every analysis stage reports one of six honest states (completed / completed_empty / failed / truncated / skipped / not_run).
- Hostile-input hardening: bounded resource-tree walk with reported truncation, linear-time IOC extraction with recorded caps, import size budget with structured refusal, size-checked PE parsing, capped anomalies with accounting, bounded structure-json output.
- App hardening: strict CSP, an IPC action allowlist, dialog-gated file paths, no fixture code in production builds, interrupted jobs shown as a distinct terminal state.
- CI runs the full 320-test Python suite and the C core ctest suite on Linux and Windows on every push, plus an ASan/UBSan build and a serve-mode smoke test against the frozen sidecar.
- Licenses: every component audited (Frida, PyInstaller, 456 Rust crates, 73 npm packages); a CI gate fails the build on any new non-allowlisted license; third-party notices ship inside the installer.

Not validated yet
- Dynamic analysis has never run against a real VirtualBox guest (verified against scripted fakes only). Real-VM validation is Phase 5 and has not been executed.
- The installer has not been tested on a clean Windows 10/11 machine and is unsigned (SmartScreen will warn).
- ELF/.deb inspection is on by default as of the Linux milestone below; it has no hostile-input testing and no accuracy measurement.

Still open
- Visible caps: some long lists are truncated without the UI saying so.
- Correlation: no contradicting evidence, not yet scoped per run.
- Jobs: cancel deadlines and full result persistence are partial.
- The shipped rules are a small demonstration set.

Upgrading from 0.2.5: existing MALHOUND_DATA databases migrate automatically (schema v1 to v4) with a backup written first.

## 0.2.5 (graph-only build)

Features
- Graph nodes carry plain-language titles with observed/inferred/unknown chips and a "why this label" evidence panel. API behaviors come from a fixed 333-entry table (exact names only). Capability, not proof of intent.
- Decision and plain-block titles are produced only when the instructions support them; otherwise a generic title is used. Loop labels need a real back edge.
- Long functions (over 25 blocks) open as an overview of at most 15 nodes, with hidden counts. "Show all" opens everything.
- Edge routing: forward edges no longer pass behind nodes (seeded geometry test, 8 random graphs x 60 nodes). Back edges are still side curves. Minimap when part of the graph is off-screen.
- New "Call graph" tab: callers and callees of the selected function, behaviors rolled up from callees shown separately as "via". Indirect calls are counted, never drawn.
- Legend ("?") and a reading-order summary for each function.
- scripts/m7_check.py: self-check of 6 questions on 5 functions per sample. A self-check, not a novice study.

Measured
- Calls mapped to a behavior: unknown PE 166/190 (87%), PuTTY 704/931 (76%).
- Unresolved indirect calls: unknown PE 96, PuTTY 1457.

Known open
- Most internal and indirect calls are unnamed, so most blocks have no behavior label.
- Overview hides blocks by rule. A group's evidence panel shows only its representative block.
- Call graph tab and minimap have no automated GUI test (screenshots only). The Tauri shell was not launched in development.

## 0.2.0

Fixes
- Coverage memory: coverage is now a set of address ranges (MH-018).
- Timeline view rendered a nonexistent field and showed blank rows on real runs; rewritten.
- Baseline "structured" metric counted `if (c) goto` as structured; now strict.

Features
- Frida hooks decode path, command line, registry name/subkey and IPv4/IPv6 host:port (MH-017). Implemented, untested on a real VM. Registry key handles are not resolved to full paths.
- CFG graph layout rewritten (barycenter ordering, back-edge routing), Fit has a 25% floor. Known flaw: long edges pass behind nodes.
- Pseudo-C: better condition lifting, `&&`/`||` contraction, explicit `goto` with labels, closed-loop `while`, for/switch recovery. On the one real sample for-loops matched 0 and switch 0 of 3 tables.
- Timeline view: category chips, keyword and partial/error filters, relative time, expandable args.
- CI runs GUI node tests.

Measured (one real sample, ground truth unknown): 44 of 110 non-thunk functions fully structured (40%, goto not counted). See docs/ACCURACY-BASELINE.md.

Known open
- Recursive disassembly of a ~1 MB PE (PuTTY) takes over 110 s.
- No licensed known-sample corpus; detection accuracy not established.

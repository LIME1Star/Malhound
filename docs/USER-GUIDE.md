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

The app has eight workspaces (the layout mirrors the PRD and is kept
for 1.0):

- **Investigation Home** - investigations, samples, analysis status
  board (which stages produced results, which failed), jobs,
  hypotheses, cross-sample comparison.
- **Binary Explorer** - per-sample structure: headers, sections,
  imports, strings, entropy.
- **Disassembly** - function list, listing with cross-references,
  pseudo-C tab, address notes (comment / label / bookmark). A `label`
  note at a function's entry renames it across the app.
- **Control Flow** - the function graph with behavior labels and the
  "why this label" evidence panel.
- **Runtime Analysis** - dynamic runs per sample, VM profiles,
  isolation preflight, run diff (compare two runs: common behaviors,
  only-A, only-B, argument differences).
- **Behavioral Analysis** - the runtime event timeline with category
  and keyword filters.
- **Evidence Explorer** - findings, hypotheses and their evidence
  links in one place.
- **Report Viewer** - HTML/JSON report preview and export.

## Typical flow

1. Create an investigation, import samples (bytes are hashed and
   stored; duplicates in one investigation are refused).
2. Run static analysis: structure, strings, IOCs, entropy, deep PE,
   encoded-string recovery. Disassembly (linear + recursive descent),
   pseudo-C, unpacking and rules are separate actions you run next.
   A stage that finds nothing records an empty finding; a stage that
   fails is recorded on its job, not as a finding.
3. (Optional, needs your VM) create a VM profile, pass the isolation
   preflight, start a run. Events are collected from the guest and
   labeled with collection gaps.
4. Compare samples on Investigation Home; diff runs in the Runtime
   workspace; annotate, label and bookmark in the Code workspace.
5. Export the report. Sections are split between tool-generated
   observations and analyst-authored conclusions; failed or missing
   stages are listed explicitly.
6. (CLI only - the GUI does not expose this yet) save the project as
   a portable file with `malhound-orchestrator call export_project` and
   reopen it with `import_project`; nothing is recomputed on import,
   the record is restored as-is.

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

## Linux samples (ELF and .deb)

Static analysis only, as for PE. Nothing is executed or loaded.

What works (tested on crafted files and on real benign system ELFs, not yet on a real Linux malware sample in the repo's test suite):
- ELF reader (on by default since Dec 18, 2026; `MALHOUND_EXPERIMENTAL_ELF=0` turns it off for a run): header, segments, sections, needed libraries, dynamic imports and exports, per-section entropy, anomalies (writable+executable segments, entry outside executable code, truncated tables, no section headers, UPX signature).
- Strings, IOC and encoded-string stages for ELF and for any unknown file type.
- Linear disassembly of executable sections for x86, x86_64, ARM (ARM mode), AArch64 and MIPS. Other architectures are reported as "not supported", never skipped silently.
- `.deb` packages: control metadata, file inventory, ELF summaries, install-script indicator patterns (download, chmod, /tmp paths, persistence, encoded exec). Members compressed with gzip, xz, bzip2 or zstd are opened; zstd goes through the system `libzstd` (the library dpkg itself depends on), so the default layout of Debian 12 and Ubuntu 22.04+ packages is read, and a machine without libzstd keeps the honest "listed but not analysed" limitation. Extraction is in memory with size and entry caps; archive paths are never used as write paths; links and devices are never created.

Known limits:
- ARM Thumb code is decoded as ARM and shows as garbage or gaps. MIPS delay slots are not modelled.
- ELF has no recursive CFG and no pseudo-C quality of the PE path. The graph shown for ELF is built
  from the linear sweep: a function's blocks are the ones inside its declared symbol size when it has
  one, otherwise the range up to the next function start. Indirect branches have no edges. Calls are
  named where the metadata proves the target: PLT stubs from the PLT relocation table, and PLT-less
  calls (`-fno-plt`, hand-written stubs) only when the computed GOT slot matches a named dynamic
  relocation exactly. Anything else is counted as an unresolved indirect call and left unnamed;
  calls to an import with no body in the file are listed on their block as external calls.
- Stripped binaries have no local function names. Function boundaries and names come from
defined function symbols (`.symtab`, or exported `.dynsym` entries) when the binary has them;
otherwise they come from call targets and PLT stubs, which is a heuristic and can miss
functions that are never called directly.
- No YARA rules exist for ELF. Capability matching uses the 18 ELF indicator rules in
  `orchestrator/malhound/rules/capa/elf/indicators.yaml` (imports, strings, stripped/UPX markers).
- `.deb` members compressed with an unknown codec are listed but not analysed (reported as such).
- Script indicators are pattern matches, not proof of intent.

### ELF rule matching

With Linux analysis on (the default), ELF files are matched against `orchestrator/malhound/rules/capa/elf/indicators.yaml` (imports,
strings, stripped/UPX markers). Results are **indicators**: they show what
a binary can do. Ordinary tools such as ssh, bash or wget also trigger
several (network client, process creation), so read them together with
context. There are no YARA rules for ELF; the report shows rules_loaded 0.

## Pseudo-C gotos and the Timeline (0.2.0)

- Pseudo-C shows an explicit `goto loc_XXXXXXXX;` where control flow could not be turned into if/while/switch. A goto is not structure: treat that function as partly unstructured and check the assembly.
- The Timeline tab lists runtime events with category chips, a keyword filter and a partial/error filter. Runtime events need a real VM run; with none, it is empty and says so.

## Reading the graph (0.2.5)

Open Disassembly, pick a function, and read the graph pane top to bottom.

- Above the graph, a short list says where execution starts, how many blocks return, how many close a loop, how many call a known Windows API, and how many calls go through a register and cannot be named statically.
- Each node has a plain-language title and a chip: observed (read from an API name or instruction), inferred, or unknown. Click a node to see the evidence behind the label.
- The coloured stripe is the behavior of an API the block calls. It shows capability, not proven intent. Example: GetTickCount is labelled "Anti-analysis" but is also used by ordinary programs.
- Functions over 25 blocks open as an overview of at most 15 nodes. "Show all" opens everything. Hidden blocks are counted on screen.
- The "?" button shows the legend. The "Call graph" tab shows who calls the selected function and what it calls (1 to 3 levels, at most 24 functions). Only direct calls are drawn. Calls through registers are counted per function and never drawn.

Known limits: most called functions inside the sample have no name, so most blocks have no behavior label. Labels come from a fixed table of 333 Windows APIs. See docs/PLAN-0.2.5.md for measured numbers.


## Added in 0.6.0 (in development)

- Call graph tab: a collapsible list "How does the entry point reach notable API calls?" with the shortest chain of direct calls (and tail jumps) from the entry function. Click a function name to focus it. Calls through registers, objects or unresolved pointers are not followed.
- Function summaries can now be "inferred": the function has no direct system call but calls helper functions that do. This is weaker than observed.
- `python scripts/run_baseline.py out.json` runs the benign false-positive baseline (see `docs/ACCURACY-BASELINE.md`).
- `link_run_evidence` (orchestrator action, CLI only; the GUI does not expose it): links runtime events of a dynamic run to static findings that contain the same artifact. A link means the same value appears in both. It does not prove intent.

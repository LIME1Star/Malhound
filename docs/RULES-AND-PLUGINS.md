# Rules and plugins

## Rules path

Drop rules into the data directory and they are picked up by the
`run_rules` stage:

- `<data>/rules/yara/*.yar` - YARA rules, matched against the sample
  bytes and against extracted strings.
- `<data>/rules/capa/*.yaml` - capa-style capability rules, matched
  against the feature bundle built from imports, strings, sections
  and disassembly.

The matchers are Malhound's own `yaralite` and `capalite` engines,
not the real YARA or capa. yaralite supports text strings with
`nocase` `wide` `ascii` `fullword`, hex strings with `??` wildcards
and `[n]`/`[n-m]` gaps, regex strings, and conditions with
`all/any/N of them`, `and`/`or`/`not`, parentheses, `filesize`,
`uint8/16/32(offset)`, and `at` / `in` offsets. Anything outside
that subset fails loudly at parse time; a rule is never silently
misread. Real capa rules do not load: capalite has its own YAML
shape (see the rules that ship with Malhound).

Additional locations can be passed per run as `extra_rule_paths`
(payload field of `run_rules`).

A match means: the bytes/features satisfy the rule. It does not mean
the behavior happens (see `docs/SAFETY.md`). Matches are recorded per
sample as findings (`yara_matches`, `capabilities`) and surface in
the Code workspace, the comparison view and the report.

## Plugin surface (sketch)

The stable extension point is the orchestrator action protocol, not
the Python internals. The GUI talks to the analysis stack exactly
this way, so anything you build on it is a peer of the GUI.

One-shot:

    malhound-orchestrator call <action> '<json-payload>'

Long-running (this is the sidecar protocol the Tauri shell uses):

    malhound-orchestrator serve

One JSON request per stdin line:

    {"id": 1, "action": "run_pseudoc", "payload": {"sample_id": 3}}

One JSON response per stdout line:

    {"id": 1, "ok": true, "result": {...}}

Errors arrive as `{"id": 1, "ok": false, "error": "..."}`.

Properties a plugin can rely on:

- Actions are pure with respect to the store: every state change is a
  recorded row (finding, note, hypothesis, job), never a side effect
  you have to guess at.
- Long analysis work runs as jobs: submit, poll `list_jobs`, cancel
  with `cancel_job`. Jobs whose process died are reaped to
  `interrupted` on the next start - a plugin never has to disambiguate
  a dead job from a slow one.
- `MALHOUND_DATA` selects the data directory; a plugin can operate on
  a scratch store without touching the analyst's data.

Current action families: samples/investigations, static analysis
(`run_static_analysis`, `run_disassembly`, `run_recursive_disasm`,
`run_deep_pe`, `run_unpack`, `run_rules`, `run_string_decoding`,
`run_pseudoc`), dynamic (`request_dynamic_run`, `stop_dynamic_run`, VM profiles and preflight),
correlation (`diff_runs`, `compare_samples`), reporting
(`preview_report`, `export_report`, `timeline`), projects
(`export_project`, `import_project`), baseline (`run_baseline`),
annotations (`set_address_note`, `list_address_notes`, hypotheses).

A future native plugin API will be layered on top of this protocol;
it will not replace it.

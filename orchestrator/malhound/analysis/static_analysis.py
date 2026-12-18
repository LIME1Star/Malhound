"""Static-analysis pipeline: runs the C core, string extraction and entropy
over a sample and records every stage as findings, including failures and
partial results (PRD 14: do not silently omit failed stages).
"""
from __future__ import annotations

from ..core import parse_pe
from ..db import Store
from ..iocs import exclude_filenames, extract_iocs
from ..jobs import JobCanceled, JobContext
from ..pedeep import deep_analyze
from ..samples import sample_bytes
from ..strings import extract_strings
from ..strdec import stack_strings, xor_single_byte


PE_STAGES = ("structure", "imports", "exports", "strings", "iocs",
             "entropy", "decode")


class _Stages:
    """Records the six-state outcome of every stage on the run row
    (MH1-STA-004): completed, completed_empty, failed, truncated,
    skipped, not_run. A stage that found nothing is completed_empty,
    never failed; a stage that raised is failed, never empty."""

    def __init__(self, store: Store, run_id: int, names) -> None:
        self.store, self.run_id = store, run_id
        self.left = list(names)
        self.current: str | None = None

    def begin(self, name: str) -> None:
        self.current = name

    def end(self, status: str = "completed", detail: str = "") -> None:
        assert self.current is not None
        self.store.set_stage_status(self.run_id, self.current, status, detail)
        self.left.remove(self.current)
        self.current = None

    def skip_rest(self, reason: str) -> None:
        if self.current is not None:
            self.left.remove(self.current)
            self.current = None
        for name in self.left:
            self.store.set_stage_status(self.run_id, name, "skipped", reason)
        self.left = []

    def finish(self, crash: bool = False) -> None:
        if crash and self.current is not None:
            self.store.set_stage_status(self.run_id, self.current, "failed",
                                        "stage raised; the run aborted here")
            self.left.remove(self.current)
            self.current = None
        for name in self.left:
            self.store.set_stage_status(self.run_id, name, "not_run",
                                        "the run ended before this stage")
        self.left = []


def run_static_analysis(store: Store, ctx: JobContext, sample_id: int,
                        elf_opt: bool | None = None) -> None:
    """Every run belongs to an analysis_runs row; findings written during
    it carry that run id, so re-analysis supersedes instead of
    duplicating (MH1-STA-003).

    elf_opt carries a per-request ELF switch (payload "experimental_elf"):
    None means "use the environment/default", which is on. Without this
    the per-request flag was ignored here while every other job honoured
    it, so a caller that asked for ELF analysis still got the refusal."""
    run_id = store.begin_run(sample_id, "static")
    st = _Stages(store, run_id, PE_STAGES)
    status = "completed"
    try:
        _run_static_body(store, ctx, sample_id, st, elf_opt)
    except JobCanceled:
        status = "stopped"
        st.finish(crash=True)
        raise
    except Exception:
        status = "failed"
        st.finish(crash=True)
        raise
    else:
        st.finish()
    finally:
        store.end_run(run_id, status)


def _run_static_body(store: Store, ctx: JobContext, sample_id: int,
                     st: _Stages, elf_opt: bool | None = None) -> None:
    store.set_sample_status(sample_id, "analyzing_static")
    ctx.progress(0.05, "reading sample")
    data = sample_bytes(store, sample_id)
    ctx.check_canceled()

    if data[:4] == b"\x7fELF":
        from ..experimental import DECLINED, elf_enabled
        if not elf_enabled(None if elf_opt is None
                           else {"experimental_elf": elf_opt}):
            store.add_finding(sample_id, "structure",
                              "unsupported_format",
                              {**DECLINED, "detected": "elf"})
            st.skip_rest("ELF input declined: Linux analysis is off for "
                         "this run (see the structure finding)")
            return
        from .elf_analysis import run_elf_analysis
        run_elf_analysis(store, ctx, sample_id, data, st)
        store.add_finding(sample_id, "structure", "experimental_notice",
                          {"experimental": True,
                           "note": "ELF analysis is the least proven part "
                                   "of the tool: ELF64 x86-64 first, "
                                   "function boundaries from symbols and "
                                   "call targets rather than a recursive "
                                   "CFG, and no hostile-input corpus. "
                                   "Reported as experimental quality, "
                                   "never as PE parity"})
        return
    if data[:2] != b"MZ":
        from .elf_analysis import run_generic_analysis
        st.skip_rest("unrecognised file type: only the type-independent "
                     "generic pipeline ran")
        run_generic_analysis(store, ctx, sample_id, data)
        return

    # Stage 1: structure via the C core.
    st.begin("structure")
    ctx.progress(0.2, "parsing PE structure")
    result = parse_pe(data)
    store.add_finding(sample_id, "structure", "pe_parse_status",
                      {"status": result.status,
                       "anomaly_count": len(result.structure.get("anomalies", []))})
    if not result.is_pe:
        store.add_finding(sample_id, "structure", "unsupported_file",
                          {"status": result.status,
                           "anomalies": result.structure.get("anomalies", []),
                           "note": "File is not a supported PE; deeper static "
                                   "analysis was not attempted rather than "
                                   "misinterpreting it."})
        store.set_sample_status(sample_id, "static_failed_not_pe")
        st.end("completed",
               f"parse status {result.status}: not a supported PE")
        st.skip_rest("not a supported PE; deeper stages were not "
                     "attempted rather than misinterpreting the file")
        return

    art = store.root / "artifacts" / f"sample-{sample_id}-structure.json"
    import json
    art.write_text(json.dumps(result.structure, indent=1), encoding="utf-8")
    store.add_finding(sample_id, "structure", "pe_structure",
                      {"artifact": art.name,
                       "machine": result.structure.get("machine"),
                       "sections": len(result.structure.get("sections", [])),
                       "imports": len(result.structure.get("imports", [])),
                       "exports": len(result.structure.get("exports", [])),
                       "indicators": result.structure.get("indicators", []),
                       "anomalies": result.structure.get("anomalies", [])})
    st.end("completed", f"parse status {result.status}")
    ctx.check_canceled()

    # Stage 2: imports/exports as searchable rows.
    st.begin("imports")
    ctx.progress(0.45, "indexing imports and exports")
    for dll in result.structure.get("imports", []):
        store.add_finding(sample_id, "imports", "imported_dll", dll)
    for dll in result.structure.get("delay_imports", []):
        store.add_finding(sample_id, "imports", "delay_imported_dll", dll)
    n_imports = (len(result.structure.get("imports", []))
                 + len(result.structure.get("delay_imports", [])))
    st.end("completed" if n_imports else "completed_empty",
           f"{n_imports} imported DLLs")
    st.begin("exports")
    for exp in result.structure.get("exports", []):
        store.add_finding(sample_id, "exports", "exported_symbol", exp)
    n_exports = len(result.structure.get("exports", []))
    st.end("completed" if n_exports else "completed_empty",
           f"{n_exports} exported symbols")
    ctx.check_canceled()

    # Stage 3: strings.
    st.begin("strings")
    ctx.progress(0.65, "extracting strings")
    strings = extract_strings(data)
    classified: dict[str, int] = {}
    for s in strings:
        classified[s.classification] = classified.get(s.classification, 0) + 1
    art = store.root / "artifacts" / f"sample-{sample_id}-strings.json"
    art.write_text(json.dumps([s._asdict() for s in strings]), encoding="utf-8")
    store.add_finding(sample_id, "strings", "string_table",
                      {"artifact": art.name, "count": len(strings),
                       "by_classification": classified,
                       "note": "Classification reflects what a string looks "
                               "like; it does not show the string was used at "
                               "runtime."})
    if not strings:
        st.end("completed_empty", "no strings extracted")
    elif len(strings) >= 100_000:
        st.end("truncated", f"showing {len(strings)} strings; "
                            f"extraction cap is 100,000")
    else:
        st.end("completed", f"{len(strings)} strings")
    ctx.check_canceled()

    # Stage 3b: IOC extraction over the extracted strings (P9). Every
    # category is reported, empty ones included; a string that looks
    # like an indicator is not evidence it was used at runtime.
    from ..memanalysis import _IOC_CATEGORIES
    st.begin("iocs")
    filtered: list = []
    raw_iocs = extract_iocs([s.value for s in strings], filtered)
    # Import module names (kernel32.dll etc.) sit in the string table of
    # nearly every PE; reporting them as filename indicators is noise.
    # They are still visible as imports and in the string table itself.
    from ..iocs import filter_known_noise
    _cert = next((d for d in result.structure.get("data_directories", [])
                  if d.get("name") == "certificate"), None)
    _cert_range = None
    if _cert and _cert.get("size"):
        try:
            _o = _cert["rva"]
            _o = int(_o, 16) if isinstance(_o, str) else int(_o)
            if _o:
                _cert_range = (_o, _o + int(_cert["size"]))
        except (ValueError, TypeError):
            _cert_range = None
    filter_known_noise(raw_iocs, strings, _cert_range, filtered)
    exclude_filenames(raw_iocs, {
        str(d.get("dll", ""))
        for d in (result.structure.get("imports", [])
                  + result.structure.get("delay_imports", []))
        if d.get("dll")
    })
    from ..iocs import split_analysis_tool_names
    tool_names = split_analysis_tool_names(raw_iocs, filtered)
    store.add_finding(sample_id, "iocs", "static_iocs",
                      {"iocs": {cat: raw_iocs.get(cat, [])
                                for cat in _IOC_CATEGORIES},
                       "analysis_tool_names": tool_names,
                       "filtered": filtered,
                       "note": "extracted from static strings; a string "
                               "that looks like an indicator is not "
                               "evidence it was used at runtime; import "
                               "module names are excluded from filename "
                               "candidates"})
    n_iocs = sum(len(raw_iocs.get(cat, [])) for cat in _IOC_CATEGORIES)
    st.end("completed" if n_iocs else "completed_empty",
           f"{n_iocs} IOC candidates across {len(_IOC_CATEGORIES)} categories")
    ctx.check_canceled()

    # Stage 4: entropy summary.
    st.begin("entropy")
    ctx.progress(0.85, "entropy analysis")
    ent = result.structure.get("entropy_detail", {})
    store.add_finding(sample_id, "entropy", "entropy_summary", {
        "file_entropy": ent.get("file_entropy"),
        "sections": ent.get("sections", []),
        "explanation": ent.get("explanation"),
    })

    # Windowed entropy: a small encrypted blob inside a big section is
    # invisible in the per-section average above.
    from ..blobscan import high_entropy_regions
    spans = []
    for sec in result.structure.get("sections", []):
        try:
            spans.append((sec["name"], int(str(sec["raw_offset"]), 0),
                          int(str(sec["raw_size"]), 0)))
        except (KeyError, ValueError):
            continue
    if sum(sz for _, _, sz in spans) <= 64 * 1024 * 1024:
        regions = high_entropy_regions(data, spans)
        store.add_finding(sample_id, "entropy", "high_entropy_regions", {
            "regions": regions, "window": 256, "threshold_bits": 7.0,
            "note": "Contiguous 256-byte windows at >= 7.0 bits/byte inside "
                    "a section (min 512 bytes). Encrypted, compressed or "
                    "random data all look like this; it is an indicator."})
    else:
        regions = []
        store.add_finding(sample_id, "entropy", "high_entropy_regions", {
            "regions": [], "skipped": "sections total over 64 MB"})

    # Stage 5: deep PE profile (overlay, Rich, imphash, cert, TLS, .NET,
    # debug dir, resources).
    ctx.progress(0.93, "deep PE profile")
    deep = deep_analyze(data)
    deep.pop("parse_status", None)
    store.add_finding(sample_id, "structure", "pe_deep", deep)

    st.end("completed", "entropy summary recorded")
    # Stage 5/6 stay part of 'structure' (deep profile) and 'decode'.
    st.begin("decode")
    ctx.progress(0.97, "encoded-string recovery")
    xor_hits = xor_single_byte(data)
    stack_hits: list[dict] = []
    store.add_finding(sample_id, "strings", "decoded_strings", {
        "xor_findings": [{k: v for k, v in f.items() if k != "strings"}
                         | {"string_count": len(f["strings"])}
                         for f in xor_hits],
        "stack_strings": stack_hits,
        "stack_strings_status": "not_attempted",
        "limitations": "Stack strings were NOT searched in this pipeline "
                       "(empty list means not attempted, not none found; "
                       "run Decode strings after disassembly). "
                       "Multi-byte and rolling-key XOR are out of scope; "
                       "runtime-generated strings are only visible to "
                       "dynamic analysis.",
    })
    st.end("completed" if xor_hits else "completed_empty",
           f"{len(xor_hits)} single-byte-XOR candidates; stack strings "
           f"not attempted in this pipeline")
    if xor_hits:
        import json as _json
        art = store.root / "artifacts" / f"sample-{sample_id}-xor-strings.json"
        art.write_text(_json.dumps(xor_hits), encoding="utf-8")

    # Trial decryption of high-entropy regions against adjacent key
    # candidates. Labeled as recovered by trial decryption; never executed.
    from ..blobscan import trial_decrypt
    from ..iocs import extract_iocs as _ex
    trials = []
    for reg in regions:
        t = trial_decrypt(data, reg)
        if t:
            t["region"] = reg
            t["payload"]["iocs"] = {k: v for k, v in _ex(
                t["payload"]["strings"]).items() if v}
            trials.append(t)
    store.add_finding(sample_id, "strings", "trial_decryption", {
        "recovered": trials, "regions_tried": len(regions),
        "limitations": "Only RC4, repeating-key XOR and their two-step "
                       "combinations were tried, with keys taken from "
                       "16/24/32-byte runs next to the region. A "
                       "miss does not mean the region is not encrypted."})

    store.set_sample_status(sample_id, "static_complete")
    ctx.progress(1.0, "static analysis complete")

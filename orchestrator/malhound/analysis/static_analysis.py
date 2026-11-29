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


def run_static_analysis(store: Store, ctx: JobContext, sample_id: int) -> None:
    """Every run belongs to an analysis_runs row; findings written during
    it carry that run id, so re-analysis supersedes instead of
    duplicating (MH1-STA-003)."""
    run_id = store.begin_run(sample_id, "static")
    status = "completed"
    try:
        _run_static_body(store, ctx, sample_id)
    except JobCanceled:
        status = "stopped"
        raise
    except Exception:
        status = "failed"
        raise
    finally:
        store.end_run(run_id, status)


def _run_static_body(store: Store, ctx: JobContext, sample_id: int) -> None:
    store.set_sample_status(sample_id, "analyzing_static")
    ctx.progress(0.05, "reading sample")
    data = sample_bytes(store, sample_id)
    ctx.check_canceled()

    if data[:4] == b"\x7fELF":
        from .elf_analysis import run_elf_analysis
        run_elf_analysis(store, ctx, sample_id, data)
        return
    if data[:2] != b"MZ":
        from .elf_analysis import run_generic_analysis
        run_generic_analysis(store, ctx, sample_id, data)
        return

    # Stage 1: structure via the C core.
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
    ctx.check_canceled()

    # Stage 2: imports/exports as searchable rows.
    ctx.progress(0.45, "indexing imports and exports")
    for dll in result.structure.get("imports", []):
        store.add_finding(sample_id, "imports", "imported_dll", dll)
    for dll in result.structure.get("delay_imports", []):
        store.add_finding(sample_id, "imports", "delay_imported_dll", dll)
    for exp in result.structure.get("exports", []):
        store.add_finding(sample_id, "exports", "exported_symbol", exp)
    ctx.check_canceled()

    # Stage 3: strings.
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
    ctx.check_canceled()

    # Stage 3b: IOC extraction over the extracted strings (P9). Every
    # category is reported, empty ones included; a string that looks
    # like an indicator is not evidence it was used at runtime.
    from ..memanalysis import _IOC_CATEGORIES
    filtered: list = []
    raw_iocs = extract_iocs([s.value for s in strings], filtered)
    # Import module names (kernel32.dll etc.) sit in the string table of
    # nearly every PE; reporting them as filename indicators is noise.
    # They are still visible as imports and in the string table itself.
    exclude_filenames(raw_iocs, {
        str(d.get("dll", ""))
        for d in (result.structure.get("imports", [])
                  + result.structure.get("delay_imports", []))
        if d.get("dll")
    })
    store.add_finding(sample_id, "iocs", "static_iocs",
                      {"iocs": {cat: raw_iocs.get(cat, [])
                                for cat in _IOC_CATEGORIES},
                       "filtered": filtered,
                       "note": "extracted from static strings; a string "
                               "that looks like an indicator is not "
                               "evidence it was used at runtime; import "
                               "module names are excluded from filename "
                               "candidates"})
    ctx.check_canceled()

    # Stage 4: entropy summary.
    ctx.progress(0.85, "entropy analysis")
    ent = result.structure.get("entropy_detail", {})
    store.add_finding(sample_id, "entropy", "entropy_summary", {
        "file_entropy": ent.get("file_entropy"),
        "sections": ent.get("sections", []),
        "explanation": ent.get("explanation"),
    })

    # Stage 5: deep PE profile (overlay, Rich, imphash, cert, TLS, .NET,
    # debug dir, resources).
    ctx.progress(0.93, "deep PE profile")
    deep = deep_analyze(data)
    deep.pop("parse_status", None)
    store.add_finding(sample_id, "structure", "pe_deep", deep)

    # Stage 6: encoded-string recovery (single-byte XOR + stack strings).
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
    if xor_hits:
        import json as _json
        art = store.root / "artifacts" / f"sample-{sample_id}-xor-strings.json"
        art.write_text(_json.dumps(xor_hits), encoding="utf-8")

    store.set_sample_status(sample_id, "static_complete")
    ctx.progress(1.0, "static analysis complete")

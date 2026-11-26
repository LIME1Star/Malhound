"""Static pipeline for ELF and for files of unknown type.

Same honesty rules as the PE pipeline: every stage is recorded, failures
and declined stages are findings, and nothing is claimed from absence.
"""
from __future__ import annotations

import json

from ..db import Store
from ..elf import parse_elf
from ..iocs import extract_iocs
from ..jobs import JobContext
from ..memanalysis import _IOC_CATEGORIES
from ..strdec import xor_single_byte
from ..strings import extract_strings

STRINGS_NOTE = ("Classification reflects what a string looks like; it "
                "does not show the string was used at runtime.")
IOC_NOTE = ("extracted from static strings; a string that looks like an "
            "indicator is not evidence it was used at runtime")


def _strings_iocs_xor(store: Store, ctx: JobContext, sid: int,
                      data: bytes) -> None:
    ctx.progress(0.6, "extracting strings")
    strings = extract_strings(data)
    classified: dict[str, int] = {}
    for s in strings:
        classified[s.classification] = classified.get(s.classification, 0) + 1
    art = store.root / "artifacts" / f"sample-{sid}-strings.json"
    art.write_text(json.dumps([s._asdict() for s in strings]))
    store.add_finding(sid, "strings", "string_table",
                      {"artifact": art.name, "count": len(strings),
                       "by_classification": classified,
                       "note": STRINGS_NOTE})
    raw = extract_iocs([s.value for s in strings])
    store.add_finding(sid, "iocs", "static_iocs", {
        "iocs": {c: raw.get(c, []) for c in _IOC_CATEGORIES},
        "note": IOC_NOTE})
    ctx.check_canceled()
    ctx.progress(0.85, "encoded-string recovery")
    hits = xor_single_byte(data)
    store.add_finding(sid, "strings", "decoded_strings", {
        "xor_findings": [{k: v for k, v in f.items() if k != "strings"}
                         | {"string_count": len(f["strings"])}
                         for f in hits],
        "stack_strings": [],
        "limitations": "Multi-byte and rolling-key XOR are out of scope; "
                       "runtime-generated strings are only visible to "
                       "dynamic analysis.",
    })
    if hits:
        (store.root / "artifacts" / f"sample-{sid}-xor-strings.json"
         ).write_text(json.dumps(hits))


def run_elf_analysis(store: Store, ctx: JobContext, sid: int,
                     data: bytes) -> None:
    ctx.progress(0.2, "parsing ELF structure")
    elf = parse_elf(data)
    store.add_finding(sid, "structure", "elf_parse_status", {
        "status": elf["status"], "anomaly_count": len(elf["anomalies"])})
    if elf["status"] != "ok" and "class" not in elf:
        # Nothing structural could be read at all.
        store.add_finding(sid, "structure", "unsupported_file", {
            "status": elf["status"], "anomalies": elf["anomalies"],
            "note": "ELF header unreadable; structure was not analysed. "
                    "Generic string/IOC stages still ran."})
    else:
        art = store.root / "artifacts" / f"sample-{sid}-structure.json"
        art.write_text(json.dumps(elf, indent=1))
        store.add_finding(sid, "structure", "elf_structure", {
            "artifact": art.name,
            **{k: elf.get(k) for k in (
                "class", "endian", "osabi", "type", "machine", "entry",
                "interpreter", "stripped", "indicators", "anomalies",
                "limitations")},
            "sections": len(elf["sections"]),
            "segments": len(elf["segments"]),
            "imports": len(elf["imports"]),
            "exports": len(elf["exports"]),
            "needed": elf["needed"]})
        ctx.progress(0.4, "indexing dynamic symbols")
        for imp in elf["imports"]:
            store.add_finding(sid, "imports", "imported_symbol", imp)
        for exp in elf["exports"]:
            store.add_finding(sid, "exports", "exported_symbol", exp)
        store.add_finding(sid, "entropy", "entropy_summary", {
            "file_entropy": elf.get("file_entropy"),
            "sections": [{"name": s["name"], "size": s["size"],
                          "entropy": s["entropy"]}
                         for s in elf["sections"]
                         if s["entropy"] is not None],
            "explanation": "Shannon entropy per section; high values "
                           "suggest compression or encryption but are "
                           "an indicator, not proof of packing."})
    ctx.check_canceled()
    _strings_iocs_xor(store, ctx, sid, data)
    ok = elf["status"] == "ok"
    store.set_sample_status(
        sid, "static_complete" if ok else "static_partial_malformed_elf")
    ctx.progress(1.0, "static analysis complete")


def run_generic_analysis(store: Store, ctx: JobContext, sid: int,
                         data: bytes) -> None:
    """Unknown file type: no structure parser applies. Strings, IOCs and
    entropy are type-independent and still run."""
    store.add_finding(sid, "structure", "unsupported_file", {
        "status": "unknown_type",
        "anomalies": [{"severity": "info", "message":
                       "File is neither PE nor ELF by magic; structure "
                       "was not analysed."}],
        "note": "No structure parser for this type. Generic string, IOC "
                "and entropy stages ran."})
    _strings_iocs_xor(store, ctx, sid, data)
    from ..elf import _entropy
    store.add_finding(sid, "entropy", "entropy_summary", {
        "file_entropy": _entropy(data), "sections": [],
        "explanation": "Whole-file Shannon entropy only; no section "
                       "layout is known for this type."})
    store.set_sample_status(sid, "static_partial_unknown_type")
    ctx.progress(1.0, "static analysis complete")

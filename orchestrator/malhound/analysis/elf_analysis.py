"""Static pipeline for ELF and for files of unknown type.

Same recording rules as the PE pipeline: every stage is recorded, failures
and declined stages become findings, and nothing is concluded from absence.
"""
from __future__ import annotations

import json
import re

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


def _begin(stages, name: str) -> bool:
    """Start a stage on the run row when the caller supplied one.

    The ELF pipeline used to record every stage as "skipped" because the
    run row only knew the PE vocabulary. It does the same work under the
    same stage names, so it records them instead of leaving a reader to
    believe nothing ran.
    """
    if stages is not None and name in stages.left:
        stages.begin(name)
        return True
    return False


def _end(stages, name: str, started: bool, status: str = "completed",
         detail: str = "") -> None:
    if started:
        stages.end(status, detail)


def _strings_iocs_xor(store: Store, ctx: JobContext, sid: int,
                      data: bytes, stages=None) -> None:
    started = _begin(stages, "strings")
    ctx.progress(0.6, "extracting strings")
    strings = extract_strings(data)
    classified: dict[str, int] = {}
    for s in strings:
        classified[s.classification] = classified.get(s.classification, 0) + 1
    art = store.root / "artifacts" / f"sample-{sid}-strings.json"
    art.write_text(json.dumps([s._asdict() for s in strings]), encoding="utf-8")
    store.add_finding(sid, "strings", "string_table",
                      {"artifact": art.name, "count": len(strings),
                       "by_classification": classified,
                       "note": STRINGS_NOTE})
    _end(stages, "strings", started, "completed",
         f"{len(strings)} strings")
    started = _begin(stages, "iocs")
    filtered: list = []
    raw = extract_iocs([s.value for s in strings], filtered)
    store.add_finding(sid, "iocs", "static_iocs", {
        "iocs": {c: raw.get(c, []) for c in _IOC_CATEGORIES},
        "filtered": filtered,
        "note": IOC_NOTE + "; loopback and wildcard/broadcast values are "
                           "listed under 'filtered', not dropped silently"})
    _notable_strings(store, sid, strings)
    _end(stages, "iocs", started, "completed",
         f"{sum(len(v) for v in raw.values())} indicators")
    ctx.check_canceled()
    started = _begin(stages, "decode")
    ctx.progress(0.85, "encoded-string recovery")
    hits = xor_single_byte(data)
    store.add_finding(sid, "strings", "decoded_strings", {
        "xor_findings": [{k: v for k, v in f.items() if k != "strings"}
                         | {"string_count": len(f["strings"])}
                         for f in hits],
        "stack_strings": [],
        "stack_strings_status": "not_attempted",
        "limitations": "Stack strings were NOT searched in this pipeline "
                       "(empty list means not attempted, not none found; "
                       "run Decode strings after disassembly). "
                       "Multi-byte and rolling-key XOR are out of scope; "
                       "runtime-generated strings are only visible to "
                       "dynamic analysis.",
    })
    if hits:
        (store.root / "artifacts" / f"sample-{sid}-xor-strings.json"
         ).write_text(json.dumps(hits), encoding="utf-8")
    _end(stages, "decode", started,
         "completed" if hits else "completed_empty",
         f"{len(hits)} single-byte XOR candidates")


def run_elf_rules(store: Store, sid: int, data: bytes, elf: dict) -> dict:
    """Match the ELF capalite rules. Indicators only; no YARA rules exist
    for ELF, which is recorded as rules_loaded 0 rather than hidden."""
    from pathlib import Path
    from ..rules import capa_match, load_capa_rules
    from ..paths import resource_root
    repo = resource_root()
    rd = repo / "rules" / "capa" / "elf"
    paths = sorted(rd.glob("*.yaml")) if rd.is_dir() else []
    rules = [r for r in load_capa_rules(paths)
             if r.get("platform") == "elf"]
    texts = {s.value for s in extract_strings(data)}
    chars = set()
    if elf.get("stripped"):
        chars.add("stripped")
    if b"UPX!" in data:
        chars.add("upx-signature")
    bundle = {"imports": {i["name"].lower() for i in elf.get("imports", [])},
              "strings": texts, "sections": {
                  s["name"].lower() for s in elf.get("sections", [])},
              "characteristics": chars, "recovered_strings": []}
    hits = capa_match(bundle, rules)
    store.add_finding(sid, "rules", "yara_matches",
                      {"matches": [], "rules_loaded": 0,
                       "note": "no YARA rules exist for ELF"})
    store.add_finding(sid, "rules", "capabilities", {
        "capabilities": hits, "rules_loaded": len(rules),
        "note": "indicators from imports and strings; they show what the "
                "binary can do, not what it did"})
    return {"capabilities": hits, "rules_loaded": len(rules)}


def _capability_matrix(elf: dict[str, Any]) -> dict[str, Any]:
    """What this build can and cannot do for this exact ELF.

    One place that answers "what will happen if I analyse this file", so
    the UI and the report do not each decide it. Every entry is per
    format+architecture and carries a reason; unsupported means no
    implementation, experimental means it runs but is not at PE parity.
    """
    from ..disasm import elf_disassembly_support
    arch_ok, arch_why = elf_disassembly_support(elf)
    rows = [
        {"feature": "elf structure", "state": "supported",
         "note": "Header, segments, sections, dynamic section, symbols, "
                 "PLT and GOT relocations, entropy, anomalies."},
        {"feature": "strings and indicators", "state": "supported",
         "note": "ASCII/UTF-8 strings, IOC extraction, single-byte XOR "
                 "recovery. Indicators, not proof of use."},
        {"feature": "disassembly",
         "state": "supported" if arch_ok else "unsupported",
         "note": ("Recursive descent of executable sections for the CFG, "
                  "plus a linear listing for the code view." if arch_ok else
                  str(arch_why or "no decoder for this architecture"))},
        {"feature": "control-flow graph", "state": "experimental",
         "note": ("Recursive descent from the entry point, declared "
                  "function symbols and PLT stubs, then from linear-sweep "
                  "call targets the descent did not reach. Indirect "
                  "branches have no edges." if arch_ok else
                  "Linear sweep only: the recursive pass implements x86 "
                  "and x86-64, so this architecture is decoded in order "
                  "and nothing is reached.")},
        {"feature": "reachability", "state": "experimental",
         "note": "Direct edges only, from the entry point the file "
                 "declares, reported separately from decoded bytes. A "
                 "shared object has no entry point and is not walked."},
        {"feature": "function boundaries",
         "state": "supported" if elf.get("function_symbols")
         else "experimental",
         "note": ("Declared function symbols where the binary has them, "
                  "call-target heuristics otherwise.")},
        {"feature": "call attribution", "state": "supported",
         "note": "PLT stubs from the PLT relocation table; PLT-less "
                 "calls only when the computed GOT slot matches a named "
                 "relocation; everything else counted as unresolved."},
        {"feature": "pseudo-C", "state": "experimental",
         "note": "Lifts the recovered functions. Heuristic boundaries, "
                 "no type recovery, not PE parity."},
        {"feature": "behaviour labels", "state": "unsupported",
         "note": "The behaviour table is Windows API based and is not "
                 "applied to ELF."},
        {"feature": "YARA rules", "state": "unsupported",
         "note": "No YARA rules exist for ELF."},
        {"feature": "capability rules", "state": "supported",
         "note": "ELF indicator rules (imports, strings, stripped/UPX "
                 "markers). Indicators, not detections."},
        {"feature": "dynamic analysis", "state": "unsupported",
         "note": "The Frida/VM path is Windows-guest only and has never "
                 "run on a real VM."},
        {"feature": "package inspection", "state": "supported",
         "note": ".deb only, in memory, with caps; zstd members are "
                 "listed and reported as not analysed. No RPM support."},
    ]
    return {"format": "elf", "class": elf.get("class"),
            "endian": elf.get("endian"), "machine": elf.get("machine"),
            "type": elf.get("type"), "features": rows,
            "note": "States are for this format and architecture only. "
                    "A supported feature still reports what it could not "
                    "analyse; nothing here is a claim about accuracy."}


def run_elf_analysis(store: Store, ctx: JobContext, sid: int,
                     data: bytes, stages=None) -> None:
    ctx.progress(0.2, "parsing ELF structure")
    started = _begin(stages, "structure")
    elf = parse_elf(data)
    store.add_finding(sid, "structure", "elf_parse_status", {
        "status": elf["status"], "anomaly_count": len(elf["anomalies"])})
    if elf["status"] != "ok" and "class" not in elf:
        # Nothing structural could be read at all.
        store.add_finding(sid, "structure", "unsupported_file", {
            "status": elf["status"], "anomalies": elf["anomalies"],
            "note": "ELF header unreadable; structure was not analysed. "
                    "Generic string/IOC stages still ran."})
        _end(stages, "structure", started, "completed",
             f"ELF header unreadable ({elf['status']}); structure not "
             "analysed")
        # Name the stages that had nothing to work on instead of letting
        # them read as "not run" with no reason.
        for name, why in (
                ("imports", "no ELF header: no dynamic symbols to index"),
                ("exports", "no ELF header: no exported symbols"),
                ("entropy", "no ELF header: no section layout to score")):
            _end(stages, name, _begin(stages, name), "skipped", why)
    else:
        art = store.root / "artifacts" / f"sample-{sid}-structure.json"
        art.write_text(json.dumps(elf, indent=1), encoding="utf-8")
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
        _end(stages, "structure", started, "completed",
             f"ELF{elf.get('class')} {elf.get('machine')}: "
             f"{len(elf['sections'])} sections, {len(elf['segments'])} "
             "segments")
        store.add_finding(sid, "structure", "capability_matrix",
                          _capability_matrix(elf))
        ctx.progress(0.4, "indexing dynamic symbols")
        started_i = _begin(stages, "imports")
        for imp in elf["imports"]:
            store.add_finding(sid, "imports", "imported_symbol", imp)
        _end(stages, "imports", started_i,
             "completed" if elf["imports"] else "completed_empty",
             f"{len(elf['imports'])} dynamic imports from "
             f"{len(elf['needed'])} needed libraries")
        started_e = _begin(stages, "exports")
        for exp in elf["exports"]:
            store.add_finding(sid, "exports", "exported_symbol", exp)
        _end(stages, "exports", started_e,
             "completed" if elf["exports"] else "completed_empty",
             f"{len(elf['exports'])} exported symbols")
        started_n = _begin(stages, "entropy")
        store.add_finding(sid, "entropy", "entropy_summary", {
            "file_entropy": elf.get("file_entropy"),
            "sections": [{"name": s["name"], "size": s["size"],
                          "entropy": s["entropy"]}
                         for s in elf["sections"]
                         if s["entropy"] is not None],
            "explanation": "Shannon entropy per section; high values "
                           "suggest compression or encryption but are "
                           "an indicator, not proof of packing."})
        _end(stages, "entropy", started_n, "completed",
             f"file entropy {elf.get('file_entropy')}")
    ctx.check_canceled()
    _strings_iocs_xor(store, ctx, sid, data, stages)
    if "class" in elf:
        run_elf_rules(store, sid, data, elf)
    ok = elf["status"] == "ok"
    store.set_sample_status(
        sid, "static_complete" if ok else "static_partial_malformed_elf")
    ctx.progress(1.0, "static analysis complete")


def run_generic_analysis(store: Store, ctx: JobContext, sid: int,
                         data: bytes) -> None:
    """Unknown file type: no structure parser applies. Strings, IOCs and
    entropy are type-independent and still run."""
    if data[:8] == b"!<arch>\n" and data[8:21] == b"debian-binary":
        _deb_package(store, sid, data)
        _strings_iocs_xor(store, ctx, sid, data)
        store.set_sample_status(sid, "static_complete")
        ctx.progress(1.0, "static analysis complete")
        return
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


def _deb_package(store: Store, sid: int, data: bytes) -> None:
    """Structure stage for a .deb: package metadata plus a flat inventory
    of what is inside. Extraction is in-memory; nothing is executed."""
    from ..unpack import _flatten, unpack_bytes
    r = unpack_bytes(f"sample-{sid}", data, None)
    nodes = list(_flatten(r["tree"]))[1:]
    inv = []
    for n in nodes:
        row = {"name": n["name"], "kind": n["kind"], "size": n["size"],
               "sha256": n.get("sha256")}
        if n.get("elf"):
            row["elf"] = n["elf"]
        if n.get("install_script"):
            row["install_script"] = True
            row["script_indicators"] = n.get("script_indicators", [])
        if n.get("unsafe_path") or n.get("unsafe_link"):
            row["unsafe_path"] = True
        inv.append(row)
    deb = r["tree"].get("deb", {})
    store.add_finding(sid, "structure", "deb_package", {
        "control": deb.get("control", {}),
        "members": deb.get("members", []),
        "not_analysed": deb.get("not_analysed", []),
        "contents": inv[:500],
        "contents_total": len(inv),
        "iocs_merged": r["iocs_merged"],
        "limitations": r["limitations"],
        "note": "Package contents are listed from static extraction. "
                "Script indicators are pattern matches, not proof of "
                "intent; scripts and binaries were never run."})


_NOTABLE = [
    ("discovery_protocol", re.compile(r"M-SEARCH|ssdp:discover|urn:.*:service")),
    ("power_command", re.compile(r"/(reboot|shutdown|poweroff|halt)$")),
    ("http_template", re.compile(r"^(GET|POST|HEAD) /|HTTP/1\.[01]")),
    ("user_agent", re.compile(r"(?i)user-agent:|^Mozilla/")),
    ("unix_system_path", re.compile(
        r"^/(proc|etc|usr/bin|usr/sbin|bin|sbin|tmp|dev|var|sys)(/|$)")),
    ("shell_or_tool", re.compile(
        r"(?i)\b(busybox|wget|curl|tftp|chmod|iptables|crontab|netcat)\b|/bin/sh")),
    ("windows_reference", re.compile(r"(?i)\bWindows (XP|NT|7|10|Vista)\b")),
    ("format_string_path", re.compile(r"/[a-z]+/%[sd]")),
]


def _notable_strings(store, sid, strings) -> None:
    """Surface strings that look unusual for a Linux binary. These are
    pattern observations about string content, not evidence of use."""
    rows = []
    for s in strings:
        for cat, rx in _NOTABLE:
            if rx.search(s.value):
                rows.append({"category": cat, "value": s.value[:200],
                             "offset": s.offset})
                break
    by_cat: dict[str, int] = {}
    for r in rows:
        by_cat[r["category"]] = by_cat.get(r["category"], 0) + 1
    store.add_finding(sid, "strings", "notable_strings", {
        "count": len(rows), "by_category": by_cat, "strings": rows[:300],
        "note": "Pattern matches on string content. They show what the "
                "binary contains, not that it uses it."})

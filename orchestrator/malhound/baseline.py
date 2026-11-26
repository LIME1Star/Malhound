"""Known-sample accuracy baseline (M6).

Runs the full static pipeline over every file in a corpus directory in
an isolated throwaway store and records what each stage actually
produced: per-stage status, indicator counts, the pseudo-C structuring
ratio, and - when an expectations file is present - whether each
expected fact was found. Measurements are reported, never asserted:
a stage that failed is recorded as failed, and an expectation that was
not met is a miss, not a footnote.

Corpus layout:
    corpus/
        sample1.exe
        sample2.dll
        expectations.json   (optional)

expectations.json:
    {
      "sample1.exe": {
        "must_contain_strings": ["http://bad.example/x"],
        "must_match_iocs": {"urls": ["http://bad.example/x"]},
        "min_structured_ratio": 0.5
      }
    }
"""
from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path
from typing import Any

from .analysis.static_analysis import run_static_analysis
from .db import Store
from .jobs import JobContext
from .pseudoc import structure_function, _JCC
from .rdisasm import recursive_disassemble
from .samples import import_sample


def _structured_ratio(cfg: dict[str, Any]) -> tuple[int, int]:
    n = 0
    fns = cfg.get("functions", [])
    for fn in fns:
        out = structure_function("f", fn["blocks"], cfg["blocks"],
                                 cfg["edges"],
                                 jump_tables=cfg.get("jump_tables"))
        if "if (" in out or "while (" in out or "do {" in out:
            n += 1
    return n, len(fns)


def measure_sample(data: bytes, name: str) -> dict[str, Any]:
    """Full static pipeline over one sample in a throwaway store."""
    started = time.time()
    with tempfile.TemporaryDirectory() as td:
        store = Store(Path(td) / "data")
        inv = store.create_investigation("baseline")
        src = Path(td) / name
        src.write_bytes(data)
        sid = import_sample(store, inv, src)
        ctx = JobContext(store, 0, __import__("threading").Event())
        stages: dict[str, str] = {}

        try:
            run_static_analysis(store, ctx, sid)
            stages["static"] = store.get_sample(sid)["analysis_status"]
        except Exception as exc:  # recorded, not hidden
            stages["static"] = f"error: {exc.__class__.__name__}"

        cfg_summary: dict[str, Any] = {}
        try:
            cfg = recursive_disassemble(data)
            structured, total = _structured_ratio(cfg)
            cfg_summary = {
                "functions": total,
                "structured_functions": structured,
                "structured_ratio": round(structured / total, 3) if total
                else None,
                "blocks": len(cfg["blocks"]),
                "jump_tables": len(cfg.get("jump_tables", [])),
            }
            stages["disasm"] = "ok"
        except Exception as exc:
            stages["disasm"] = f"error: {exc.__class__.__name__}"

        iocs: dict[str, int] = {}
        strings_count = None
        for f in store.findings_for(sid):
            if f["kind"] == "static_iocs":
                iocs = {c: len(v) for c, v in
                        f["data"].get("iocs", {}).items() if v}
            elif f["kind"] == "string_table":
                strings_count = f["data"].get("count")
        store.close()
    return {
        "name": name,
        "stages": stages,
        "iocs_found": iocs,
        "strings": strings_count,
        **cfg_summary,
        "seconds": round(time.time() - started, 2),
    }


def check_expectations(measured: dict[str, Any],
                       expected: dict[str, Any]) -> list[dict[str, Any]]:
    """Each expectation becomes a named hit or miss with its evidence."""
    verdicts: list[dict[str, Any]] = []

    def strings_have(needle: str) -> bool:
        return needle in (measured.get("_string_values") or [])

    for s in expected.get("must_contain_strings", []):
        verdicts.append({
            "expectation": f"string present: {s}",
            "met": strings_have(s),
        })
    for cat, values in expected.get("must_match_iocs", {}).items():
        found = measured.get("_ioc_values", {}).get(cat, [])
        for v in values:
            verdicts.append({
                "expectation": f"{cat} ioc: {v}",
                "met": v in found,
            })
    ratio_req = expected.get("min_structured_ratio")
    if ratio_req is not None:
        ratio = measured.get("structured_ratio") or 0.0
        verdicts.append({
            "expectation": f"structured ratio >= {ratio_req}",
            "met": ratio >= ratio_req,
            "measured": ratio,
        })
    return verdicts


def run_baseline(corpus_dir: str, dest: str) -> dict[str, Any]:
    corpus = Path(corpus_dir)
    if not corpus.is_dir():
        raise FileNotFoundError(corpus_dir)
    exp_path = corpus / "expectations.json"
    expectations = (json.loads(exp_path.read_text())
                    if exp_path.exists() else {})
    results = []
    for f in sorted(corpus.iterdir()):
        if f.name == "expectations.json" or not f.is_file():
            continue
        m = measure_sample(f.read_bytes(), f.name)
        # string/ioc detail for expectation checks (kept out of the report)
        exp = expectations.get(f.name)
        if exp:
            with tempfile.TemporaryDirectory() as td:
                store = Store(Path(td) / "d")
                inv = store.create_investigation("b")
                src = Path(td) / f.name
                src.write_bytes(f.read_bytes())
                sid = import_sample(store, inv, src)
                ctx = JobContext(store, 0, __import__("threading").Event())
                run_static_analysis(store, ctx, sid)
                art = store.root / "artifacts" / f"sample-{sid}-strings.json"
                m["_string_values"] = (
                    [s["value"] for s in json.loads(art.read_text())]
                    if art.exists() else [])
                for fnd in store.findings_for(sid):
                    if fnd["kind"] == "static_iocs":
                        m["_ioc_values"] = fnd["data"].get("iocs", {})
                store.close()
            m["verdicts"] = check_expectations(m, exp)
            m.pop("_string_values", None)
            m.pop("_ioc_values", None)
        results.append(m)
    summary = {
        "tool": "MALHOUND baseline",
        "generated_at": time.time(),
        "corpus": str(corpus),
        "samples": results,
        "note": ("Measured output per sample. A stage marked error "
                 "failed; a verdict marked false was not met. No "
                 "verdict is ever inferred from absence of evidence."),
    }
    with open(dest, "w") as fh:
        json.dump(summary, fh, indent=1)
    return summary

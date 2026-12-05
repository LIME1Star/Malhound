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
import re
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


_CONSTRUCT = re.compile(r"^\s*(if \(.*\) \{|while \(|do \{|for \(|switch \()", re.M)
_ASM_BRANCH = re.compile(r"/\* asm: j")
_GOTO = re.compile(r"\bgoto loc_")


def structuring_stats(cfg: dict[str, Any]) -> dict[str, Any]:
    """Strict structuring measurement over a CFG artifact.

    thunks     single-block `jmp [IAT]` functions (nothing to structure)
    full       branches all inside structured constructs: no goto, no asm
               branch left
    goto_only  no asm branch left, but some branches are explicit gotos;
               readable, NOT counted as structured
    partial    some structured constructs plus asm branches
    none       branches present, no structured construct
    ratio      full / (functions - thunks)
    """
    bmap = {b["start"]: b for b in cfg.get("blocks", [])}
    res = {"functions": 0, "thunks": 0, "full": 0, "goto_only": 0,
           "partial": 0, "none": 0, "goto_branches": 0, "asm_branches": 0}
    for fn in cfg.get("functions", []):
        res["functions"] += 1
        out = structure_function("f", fn["blocks"], cfg["blocks"],
                                 cfg["edges"],
                                 jump_tables=cfg.get("jump_tables"))
        # drop the signature line and the leading "//" header comments
        body = "\n".join(
            ln for k, ln in enumerate(out.split("\n"))
            if k > 0 and not (ln.startswith("//")))
        asm = len(_ASM_BRANCH.findall(body))
        gts = len(_GOTO.findall(body))
        built = len(_CONSTRUCT.findall(body))
        if len(fn["blocks"]) == 1 and asm == 1 and not built:
            ins = bmap.get(fn["blocks"][0], {}).get("instructions", [])
            if len(ins) == 1 and ins[0]["mnemonic"] == "jmp":
                res["thunks"] += 1
                continue
        res["goto_branches"] += gts
        res["asm_branches"] += asm
        if asm == 0 and gts == 0:
            res["full"] += 1
        elif asm == 0:
            res["goto_only"] += 1
        elif built:
            res["partial"] += 1
        else:
            res["none"] += 1
    real = res["functions"] - res["thunks"]
    res["real_functions"] = real
    res["ratio"] = round(res["full"] / real, 3) if real else None
    return res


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
            st = structuring_stats(cfg)
            cfg_summary = {
                "functions": st["functions"],
                "structured_functions": st["full"],
                "structured_ratio": st["ratio"],
                "structuring": st,
                "blocks": len(cfg["blocks"]),
                "jump_tables": len(cfg.get("jump_tables", [])),
            }
            stages["disasm"] = "ok"
        except Exception as exc:
            stages["disasm"] = f"error: {exc.__class__.__name__}"

        # Rule and correlation output. On a known-benign sample every hit
        # here is a false positive, so the counts are recorded per sample.
        rules_summary: dict[str, Any] = {}
        try:
            from .cli import _job_correlate, _job_rules
            r = _job_rules(store, ctx, {"sample_id": sid})
            rules_summary = {
                "yara_hits": [h["rule"] for h in r.get("yara", [])],
                "capability_hits": [c["capability"]
                                    for c in r.get("capabilities", [])],
            }
            try:
                rules_summary["hypotheses"] = len(
                    store.hypotheses_for(sid)) if hasattr(
                        store, "hypotheses_for") else None
            except Exception:
                rules_summary["hypotheses"] = None
            stages["rules"] = "ok"
        except Exception as exc:
            stages["rules"] = f"error: {exc.__class__.__name__}"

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
        "rules": rules_summary,
        "ioc_total": sum(iocs.values()),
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
    if expected.get("benign"):
        # Ground truth: benign. Every rule hit is a false positive.
        hits = (measured.get("rules", {}).get("yara_hits", [])
                + measured.get("rules", {}).get("capability_hits", []))
        verdicts.append({
            "expectation": "benign: no YARA/capability rule hits",
            "met": not hits, "measured": hits})
    cap = expected.get("max_ioc_total")
    if cap is not None:
        verdicts.append({
            "expectation": f"IOC candidates <= {cap}",
            "met": measured.get("ioc_total", 0) <= cap,
            "measured": measured.get("ioc_total")})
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
    expectations = (json.loads(exp_path.read_text(encoding="utf-8"))
                    if exp_path.exists() else {})
    results = []
    for f in sorted(corpus.iterdir()):
        if f.name in ("expectations.json", "manifest.json") or not f.is_file():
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
                    [s["value"] for s in json.loads(art.read_text(encoding="utf-8"))]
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
    with open(dest, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=1)
    return summary

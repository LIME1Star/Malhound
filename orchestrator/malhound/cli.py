"""malhound-orchestrator CLI: the defined interface between the Tauri shell
and the analysis stack. JSON in, JSON out. Also usable directly by analysts.

Usage:
  malhound-orchestrator call <action> <json-payload>   (one-shot, sync)
  malhound-orchestrator serve            (long-running JSONL mode: async,
                                          cancellable jobs; used by the
                                          Tauri sidecar)

Actions:
  create_investigation   {name}
  list_investigations    {}
  rename_investigation   {investigation_id, name}
  delete_investigation   {investigation_id}   (destructive; GUI confirms first)
  import_sample          {investigation_id, path}
  run_static_analysis    {sample_id}            (job-tracked; async in serve mode)
  run_unpack           {sample_id, passwords?, max_depth?}  (recursive inert unpacking)
  run_disassembly        {sample_id}
  correlate              {sample_id}
  get_hypotheses         {sample_id}
  set_hypothesis_state   {hypothesis_id, state}
  add_annotation         {target_type, target_id, body}
  request_dynamic_run    {sample_id, vm_name, allow_contained_network}
  stop_dynamic_run       {run_id}
  timeline               {run_id, category?, process?, keyword?}
  diff_runs              {run_id_a, run_id_b}   (multi-run differential)
  compare_samples        {sample_ids?} | {investigation_id}  (cross-sample)
  export_report          {investigation_id, dest, format: html|json}
  list_jobs              {}
"""
from __future__ import annotations

import json
import os
import sys
import threading
import traceback
from pathlib import Path
from typing import Any

from .db import Store
from .disasm import disassemble_sample
from .jobs import JobCanceled, JobContext, JobRunner
from .samples import SampleTooLargeError, import_sample, sample_bytes
from .analysis.static_analysis import run_static_analysis
from .correlation.engine import correlate_sample
from .dynamic.run import DynamicRunner
from .dynamic.vm import VMProfile, VirtualBoxProvider
from .emulate import emulate_range, find_decode_stub_candidates
from .pedeep import deep_analyze
from .report.report import export_json, render_html
from .rdisasm import recursive_disassemble
from .rules import (build_feature_bundle, capa_match, default_rule_dirs,
                    load_capa_rules, parse_yara_rules, yara_match)
from .strings import extract_strings
from .unpack import unpack_bytes
from .strdec import xor_recovered_values, xor_single_byte


def _store(payload: dict[str, Any]) -> Store:
    data_dir = payload.pop("data_dir", None) or os.environ.get(
        "MALHOUND_DATA", str(Path.home() / ".malhound"))
    return Store(data_dir)


class ServeContext:
    """State owned by the long-lived serve process (MH1-ARC-002 lite):
    one store, one job runner, one dynamic runner. A dynamic run lives
    longer than any single request, so only this context can own one -
    a one-shot dispatch would close the store under the collector's
    event callback and lose every event (X-1 / MH1-DYN-001)."""

    def __init__(self, store: Store):
        self.store = store
        self.jobs = JobRunner(store)
        if os.environ.get("MALHOUND_SMOKE_FAKE_VM") == "1":
            # Smoke-test hook (dynamic/fakes.py): scripted provider and
            # collector so scripts/smoke_test.py can drive a full
            # dynamic run without a real VM. Test-only; unset in any
            # real deployment.
            from .dynamic.fakes import (SmokeFakeCollector,
                                        SmokeFakeProvider)
            self.dynamic = DynamicRunner(
                store, provider=SmokeFakeProvider(),
                collector_factory=lambda profile, guest_path:
                    SmokeFakeCollector())
        else:
            self.dynamic = DynamicRunner(store)


def _job_static(store, ctx, payload):
    sid = payload["sample_id"]
    run_static_analysis(store, ctx, sid,
                        elf_opt=payload.get("experimental_elf"))
    return {"sample_id": sid,
            "status": store.get_sample(sid)["analysis_status"]}


def _job_disassembly(store, ctx, payload):
    sid = payload["sample_id"]
    out = disassemble_sample(sample_bytes(store, sid))
    insns = out.pop("_instructions", [])
    art = store.root / "artifacts" / f"sample-{sid}-disasm.json"
    art.write_text(json.dumps(insns), encoding="utf-8")
    store.add_finding(sid, "disasm", "disassembly_summary",
                      {k: v for k, v in out.items()})
    store.add_finding(sid, "disasm", "disassembly_listing",
                      {"artifact": art.name, "count": len(insns)})
    return {"functions": len(out["functions"]),
            "basic_blocks": len(out.get("basic_blocks", [])),
            "limitations": out["limitations"]}


def _job_recursive_disasm(store, ctx, payload):
    sid = payload["sample_id"]
    raw = sample_bytes(store, sid)
    if raw[:4] == b"\x7fELF":
        from .experimental import DECLINED, elf_enabled
        if not elf_enabled(payload):
            store.add_finding(sid, "disasm", "unsupported_format",
                              {**DECLINED, "detected": "elf"})
            return {**DECLINED, "functions": 0, "blocks": 0, "edges": 0}
        from .disasm import elf_cfg
        from .elfcfg import recursive_disassemble_elf
        rec = recursive_disassemble_elf(raw)
        if rec.get("mode") == "recursive":
            # Real recursive descent over the ELF image, through the same
            # CFGBuilder the PE path uses: blocks stop where control flow
            # stops, and data inside an executable section is not decoded as
            # instructions.
            out = rec
            out["linear_only"] = False
            out["experimental"] = True
            out["coverage_mode"] = "recursive_descent"
        else:
            out = elf_cfg(raw)
            out["linear_only"] = True
            out["experimental"] = True
            out["coverage_mode"] = "linear_sweep"
            out["limitations"] = (list(out.get("limitations") or [])
                                  + list(rec.get("limitations") or []))
    else:
        out = recursive_disassemble(raw)
    blocks = out.pop("blocks")
    edges = out.pop("edges")
    functions = out.pop("functions")
    semantics = None
    label_error = None
    if raw[:2] == b"MZ" and blocks:
        try:
            from .core import parse_pe
            from .graphsem import annotate
            semantics = annotate(raw, parse_pe(raw).structure, blocks,
                                 edges, functions)
        except Exception as exc:  # labels are optional; never hide the CFG
            label_error = f"graph labels unavailable: {exc}"
            semantics = {"error": label_error}
    if label_error:
        # A failed label stage must be visible, not just absent from the
        # artifact (decision report F5).
        store.add_finding(sid, "disasm", "graph_labels", {
            "available": False, "error": label_error})
    elif semantics is not None:
        store.add_finding(sid, "disasm", "graph_labels", {
            "available": True,
            "blocks_labelled": len(semantics.get("blocks") or {}),
            "functions_labelled": len(semantics.get("functions") or {})})
    art = store.root / "artifacts" / f"sample-{sid}-cfg.json"
    store.add_finding(sid, "disasm", "cfg_summary",
                      {**out, "artifact": art.name})
    limitations = list(out.get("limitations") or [])
    if label_error:
        limitations.append(label_error)
    art.write_text(json.dumps({
        "blocks": blocks, "edges": edges, "functions": functions,
        "semantics": semantics,
        "jump_tables": out.get("jump_tables", []),
        "coverage": out.get("coverage", {}),
        "ownership": out.get("ownership", {}),
        "limitations": limitations,
        "seeding": out.get("seeding", {})}), encoding="utf-8")
    return {"functions": len(functions),
            "blocks": len(blocks), "edges": len(edges),
            "coverage": out["coverage"],
            "jump_tables": len(out["jump_tables"])}


def _job_deep_pe(store, ctx, payload):
    sid = payload["sample_id"]
    out = deep_analyze(sample_bytes(store, sid))
    store.add_finding(sid, "structure", "pe_deep", out)
    return out


def _job_unpack(store, ctx, payload):
    sid = payload["sample_id"]
    outdir = store.root / "artifacts" / f"sample-{sid}-carved"
    out = unpack_bytes(
        f"sample-{sid}", sample_bytes(store, sid), outdir,
        passwords=payload.get("passwords"),
        max_depth=int(payload.get("max_depth", 4)),
        experimental_elf=(True if payload.get("experimental_elf")
                          else None))
    store.add_finding(sid, "unpack", "recursive_unpack",
                      {k: v for k, v in out.items() if k != "tree"})
    return out


def _job_rules(store, ctx, payload):
    sid = payload["sample_id"]
    data = sample_bytes(store, sid)
    from .core import parse_pe
    parsed = parse_pe(data)
    if not parsed.is_pe and data[:4] == b"\x7fELF":
        from .experimental import DECLINED, elf_enabled
        if not elf_enabled(payload):
            store.add_finding(sid, "rules", "unsupported_format",
                              {**DECLINED, "detected": "elf"})
            return {"yara": [], "capabilities": [], **DECLINED}
        from .analysis.elf_analysis import run_elf_rules
        from .elf import parse_elf
        elf = parse_elf(data)
        if "class" in elf:
            r = run_elf_rules(store, sid, data, elf)
            return {"yara": [], "experimental": True, "capabilities": [
                {"capability": c["capability"], "attck": c["attck"]}
                for c in r["capabilities"]]}
    if not parsed.is_pe:
        return {"yara": [], "capabilities": [],
                "note": "not a PE; rules skipped"}
    pe_info = parsed.structure
    pe_deep = deep_analyze(data)
    strings_result = {"strings": [
        {"text": es.value, "offset": es.offset}
        for es in extract_strings(data)]}
    recoveries = [
        {"method": "xor_decode", "value": v}
        for v in xor_recovered_values(xor_single_byte(data))]
    from .paths import resource_root
    repo = resource_root()
    yara_paths, capa_paths = default_rule_dirs(repo)
    extra = payload.get("extra_rule_paths", [])
    yara_rules = []
    for p in list(yara_paths) + [Path(e) for e in extra
                                 if str(e).endswith(".yar")]:
        yara_rules.extend(parse_yara_rules(p.read_text(encoding="utf-8")))
    yhits = yara_match(data, yara_rules)
    bundle = build_feature_bundle(pe_info, pe_deep, strings_result,
                                  recoveries, yara_matches=yhits)
    # Blob findings from the static pipeline become characteristics, so
    # capability rules can use them. Source and label travel with them.
    for f in store.findings_for(sid, "entropy"):
        if f["kind"] == "high_entropy_regions" and f["data"].get("regions"):
            bundle["characteristics"].add("high-entropy-region")
    for f in store.findings_for(sid, "strings"):
        if f["kind"] != "trial_decryption":
            continue
        for t in f["data"].get("recovered", []):
            bundle["characteristics"].add("trial-decrypted-payload")
            pl = t.get("payload", {})
            if pl.get("api_hash_resolutions"):
                bundle["characteristics"].add("api-hash-stub")
            for r in pl.get("api_hash_resolutions", []):
                bundle["characteristics"].add("payload-api:" + r["api"].lower())
            bundle["recovered_strings"].extend(pl.get("strings", []))
    capa_rules = load_capa_rules(
        list(capa_paths) + [Path(e) for e in extra
                            if str(e).endswith((".yaml", ".yml"))])
    chits = capa_match(bundle, capa_rules)
    store.add_finding(sid, "rules", "yara_matches",
                      {"matches": yhits,
                       "rules_loaded": len(yara_rules)})
    caps_data = {"capabilities": chits, "rules_loaded": len(capa_rules)}
    if not capa_rules and not yara_rules:
        caps_data["warning"] = (
            "no rules were loaded (rules directory missing or empty); "
            "an empty result here does not mean the sample is clean")
    store.add_finding(sid, "rules", "capabilities", caps_data)
    return {"yara": [{"rule": h["rule"], "tags": h["tags"]}
                     for h in yhits],
            "capabilities": [{"capability": c["capability"],
                              "attck": c["attck"]} for c in chits]}


def _job_string_decoding(store, ctx, payload):
    sid = payload["sample_id"]
    data = sample_bytes(store, sid)
    xor_hits = xor_single_byte(data)
    store.add_finding(sid, "strings", "xor_decode",
                      {"recovered": xor_hits,
                       "count": len(xor_hits)})
    art = store.root / "artifacts" / f"sample-{sid}-disasm.json"
    stack: list[dict[str, Any]] = []
    stack_note = None
    if art.exists():
        from .strdec import stack_strings
        stack = stack_strings(json.loads(art.read_text(encoding="utf-8")))
        store.add_finding(sid, "strings", "stack_strings",
                          {"recovered": stack, "count": len(stack)})
    else:
        stack_note = ("stack-string recovery skipped: run "
                      "run_disassembly first to produce the "
                      "instruction listing artifact")
    return {"xor_recovered": len(xor_hits),
            "stack_recovered": len(stack),
            "stack_note": stack_note}


def _job_correlate(store, ctx, payload):
    return {"created_hypotheses": correlate_sample(
        store, payload["sample_id"])}

LONG_ACTIONS: dict[str, tuple[str, Any]] = {
    "run_static_analysis": ("static", _job_static),
    "run_disassembly": ("disasm", _job_disassembly),
    "run_recursive_disasm": ("rdisasm", _job_recursive_disasm),
    "run_deep_pe": ("pedeep", _job_deep_pe),
    "run_unpack": ("unpack", _job_unpack),
    "run_rules": ("rules", _job_rules),
    "run_string_decoding": ("strdec", _job_string_decoding),
    "correlate": ("correlate", _job_correlate),
}


def dispatch(action: str, payload: dict[str, Any], *,
             _serve: ServeContext | None = None,
             reap_on_open: bool = False) -> Any:
    # Serve mode passes its context so every action shares the one
    # long-lived store and dynamic runner; one-shot mode opens its own
    # store here and closes it on the way out. Reaping interrupted jobs
    # happens once per PROCESS start (reap_on_open, or serve_main),
    # never per dispatch - reaping here marked other live jobs
    # 'interrupted' while they were still running (X-2 / MH1-JOB-001).
    store = _serve.store if _serve is not None else _store(payload)
    if reap_on_open:
        store.reap_interrupted_jobs()
    try:
        if action == "cancel_job":
            # One-shot mode has no in-memory runner; cancellation only
            # exists in serve mode, where the JobRunner lives.
            return {"canceled": False,
                    "note": "cancellation requires serve mode "
                            "(malhound-orchestrator serve)"}
        if action in LONG_ACTIONS:
            kind, fn = LONG_ACTIONS[action]
            job_id = store.job_create(kind, "sample", payload["sample_id"])
            store.job_update(job_id, status="running")
            ctx = JobContext(store, job_id, threading.Event())
            try:
                result = fn(store, ctx, payload)
            except JobCanceled:
                store.job_update(job_id, status="canceled",
                                 detail="canceled by analyst")
                return {"job_id": job_id, "status": "canceled"}
            except Exception:
                store.job_update(job_id, status="failed",
                                 detail=traceback.format_exc(limit=5))
                raise
            store.job_update(job_id, status="completed", progress=1.0)
            return result
        if action == "create_investigation":
            return {"id": store.create_investigation(payload["name"])}
        if action == "rename_investigation":
            store.rename_investigation(payload["investigation_id"],
                                       payload["name"])
            store.db.commit()
            return {"ok": True}
        if action == "delete_investigation":
            # Destructive: removes the investigation and everything it
            # owns. The GUI is expected to confirm with the user before
            # calling this; the action itself does not ask.
            store.delete_investigation(payload["investigation_id"])
            store.db.commit()
            return {"ok": True}
        if action == "list_investigations":
            return store.list_investigations()
        if action == "delete_investigation":
            # Irreversible for the investigation's rows; shared sample
            # blobs survive while another investigation references them
            # (MH1-PER-004). Callers must confirm with the user first.
            store.delete_investigation(payload["investigation_id"])
            return {"deleted": payload["investigation_id"]}
        if action == "rename_investigation":
            store.rename_investigation(payload["investigation_id"],
                                       payload["name"])
            return {"renamed": payload["investigation_id"]}
        if action == "import_sample":
            try:
                return {"sample_id": import_sample(
                    store, payload["investigation_id"], payload["path"])}
            except SampleTooLargeError as exc:
                # Structured refusal (MH1-SEC-001): the file is absent
                # from the store and the caller sees the budget.
                return {"error": str(exc), "reason": "sample_too_large",
                        "size": exc.size, "cap": exc.cap}
        if action == "find_decode_stubs":
            return find_decode_stub_candidates(
                sample_bytes(store, payload["sample_id"]))
        if action == "emulate_range":
            sid = payload["sample_id"]
            out = emulate_range(sample_bytes(store, sid),
                                int(str(payload["start_rva"]), 16))
            store.add_finding(sid, "strings", "emulation_recovery",
                              {k: v for k, v in out.items() if k != "recovered"}
                              | {"recovered_preview": out["recovered"][:20]})
            return out
        if action == "list_samples":
            return store.list_samples(payload["investigation_id"])
        if action == "get_findings":
            return store.findings_for(payload["sample_id"],
                                      payload.get("stage"),
                                      bool(payload.get("include_superseded")))
        if action == "get_runs":
            return store.runs_for(payload["sample_id"],
                                  payload.get("kind"))
        if action == "get_cfg":
            sid = payload["sample_id"]
            art = store.root / "artifacts" / f"sample-{sid}-cfg.json"
            if not art.exists():
                return {"available": False,
                        "note": "run run_recursive_disasm first"}
            return {"available": True, **json.loads(art.read_text(encoding="utf-8"))}
        if action == "get_cfg_summary":
            # The function list and the counts, without the 186k blocks: the
            # graph path uses this so it never pulls the whole artifact.
            from .callgraphview import summarize
            sid = payload["sample_id"]
            art = store.root / "artifacts" / f"sample-{sid}-cfg.json"
            if not art.exists():
                return {"available": False,
                        "note": "run run_recursive_disasm first"}
            return summarize(json.loads(art.read_text(encoding="utf-8")))
        if action == "get_block_detail":
            # The instructions of one block, fetched when a reader opens it.
            from .callgraphview import block_detail
            sid = payload["sample_id"]
            art = store.root / "artifacts" / f"sample-{sid}-cfg.json"
            if not art.exists():
                return {"available": False,
                        "note": "run run_recursive_disasm first"}
            return block_detail(json.loads(art.read_text(encoding="utf-8")),
                                payload["block_start"])
        if action == "get_call_graph":
            # A selection of the call graph, not the whole thing: the viewer
            # draws a readable neighbourhood and is told what it left out.
            from .callgraphview import select_view
            sid = payload["sample_id"]
            art = store.root / "artifacts" / f"sample-{sid}-cfg.json"
            if not art.exists():
                return {"available": False,
                        "note": "run run_recursive_disasm first"}
            cfg = json.loads(art.read_text(encoding="utf-8"))
            if (payload.get("mode") or "") == "all":
                from .callgraphview import select_all
                return select_all(cfg)
            return select_view(
                cfg,
                focus=payload.get("function_va"),
                depth=int(payload.get("depth") or 2),
                node_cap=int(payload.get("node_cap") or 12),
                direction=payload.get("direction") or "both",
                caller_cap=int(payload.get("caller_cap") or 3),
                callee_cap=int(payload.get("callee_cap") or 6))
        if action == "get_graph_bundle":
            # The one answer the call-graph tab holds: the summary, the
            # selection and at most one open detail, measured together
            # against the viewer budget. Three separate calls could each sit
            # under the cap while their sum did not, so the tab asks once.
            from .callgraphview import bundle_view
            sid = payload["sample_id"]
            art = store.root / "artifacts" / f"sample-{sid}-cfg.json"
            if not art.exists():
                return {"available": False,
                        "note": "run run_recursive_disasm first"}
            mode = payload.get("mode") or None
            node_cap = int(payload.get("node_cap") or 12)
            callers = min(4, max(2, round(node_cap * 0.25)))
            callees = max(1, node_cap - 1 - callers)
            return bundle_view(
                json.loads(art.read_text(encoding="utf-8")),
                focus=payload.get("function_va"),
                node_cap=node_cap,
                caller_cap=callers,
                callee_cap=callees,
                detail_block=payload.get("detail_block"),
                mode=mode,
                depth=int(payload.get("depth") or 2))
        if action == "get_hypotheses":
            return store.hypotheses_for(payload["sample_id"])
        if action == "set_hypothesis_state":
            store.set_hypothesis_state(payload["hypothesis_id"],
                                       payload["state"])
            return {"ok": True}
        if action == "add_annotation":
            return {"id": store.add_annotation(
                payload["target_type"], payload["target_id"], payload["body"])}
        if action == "investigation_overview":
            from .report.report import stage_gap_lines
            inv_id = payload["investigation_id"]
            inv = next((i for i in store.list_investigations()
                        if i["id"] == inv_id), None)
            if not inv:
                return {"error": f"no investigation {inv_id}"}
            out_samples = []
            for smp in store.list_samples(inv_id):
                fnd = store.findings_for(smp["id"])
                present = {f["stage"] for f in fnd}
                counts: dict[str, int] = {}
                for f in fnd:
                    counts[f["stage"]] = counts.get(f["stage"], 0) + 1
                gaps = []
                if smp["analysis_status"] == "static_failed_not_pe":
                    gaps.append("static analysis: file is not a supported "
                                "PE; deeper inspection was not attempted")
                if smp["analysis_status"] == "static_partial_unknown_type":
                    gaps.append("static analysis: file type not recognised; only "
                        "type-independent stages (strings, IOCs, entropy) ran")
                if smp["analysis_status"] == "static_partial_malformed_elf":
                    gaps.append("static analysis: ELF is malformed or truncated; "
                        "structure is partial, see anomalies")
                _, stage_status = store.latest_static_stage_statuses(
                    smp["id"])
                gaps.extend(stage_gap_lines(present, stage_status))
                runs = store.db.execute(
                    "SELECT COUNT(*) FROM analysis_runs WHERE sample_id=?"
                    " AND kind='dynamic'",
                    (smp["id"],)).fetchone()[0]
                if not runs:
                    gaps.append("dynamic analysis: never run; no runtime "
                                "evidence exists")
                out_samples.append({
                    "identity": {k: smp[k] for k in (
                        "id", "sha256", "md5", "sha1", "size", "file_name",
                        "detected_type", "imported_at", "analysis_status")},
                    "finding_counts": counts,
                    "hypothesis_count": len(store.hypotheses_for(smp["id"])),
                    "annotations": store.annotations_for("sample", smp["id"]),
                    "run_count": runs,
                    "gaps": gaps,
                })
            return {"investigation": inv, "samples": out_samples,
                    "jobs": store.jobs(20)}
        if action == "list_annotations":
            return store.annotations_for(payload["target_type"],
                                         int(payload["target_id"]))
        if action == "save_vm_profile":
            from .dynamic.profiles import save_profile
            return save_profile(store, payload)
        if action == "list_vm_profiles":
            from .dynamic.profiles import list_profiles
            return list_profiles(store)
        if action == "delete_vm_profile":
            from .dynamic.profiles import delete_profile
            return {"deleted": delete_profile(store, payload["name"])}
        if action == "preflight_vm":
            # The analyst's own full lifecycle check on their own host:
            # gate, restore, start, guest-control probe, copy probe,
            # optional frida probe, poweroff, restore. Never raises.
            from .dynamic.profiles import get_profile
            from .scripts.validate_vm_lifecycle import validate_lifecycle
            try:
                profile = get_profile(store, payload["vm_name"],
                                      guest_password=payload.get(
                                          "guest_password", ""))
            except KeyError as exc:
                return {"ok": False, "steps": [],
                        "error": str(exc)}
            return validate_lifecycle(
                VirtualBoxProvider(), profile,
                frida_probe=bool(profile.frida_address))
        if action == "verify_vm":
            vm_name = payload.get("vm_name", "")
            if payload.get("use_saved_profile"):
                from .dynamic.profiles import get_profile
                try:
                    profile = get_profile(store, vm_name)
                except KeyError as exc:
                    return {"provider_available": True, "verified": False,
                            "checks": [], "note": str(exc)}
            else:
                profile = VMProfile(
                    name=vm_name,
                    allow_contained_network=payload.get(
                        "allow_contained_network", False))
            provider = VirtualBoxProvider()
            if not provider.available():
                return {"provider_available": False, "verified": False,
                        "note": "VirtualBox provider not found on this host; "
                                "dynamic analysis is unavailable. No run was "
                                "started and nothing was executed."}
            rep = provider.verify(profile)
            out = json.loads(rep.to_json())
            out["provider_available"] = True
            return out
        if action == "list_runs":
            q = ("SELECT id, sample_id, kind, vm_profile, status, started_at,"
                 " ended_at, isolation_report FROM analysis_runs")
            args: tuple = ()
            if payload.get("sample_id"):
                q += " WHERE sample_id=?"
                args = (payload["sample_id"],)
            q += " ORDER BY id DESC LIMIT 100"
            rows = store.db.execute(q, args).fetchall()
            cols = ["id", "sample_id", "kind", "vm_profile", "status",
                    "started_at", "ended_at", "isolation_report"]
            return [dict(zip(cols, r)) for r in rows]
        if action == "preview_report":
            inv_id = payload["investigation_id"]
            dest = store.root / "artifacts" / f"report-preview-{inv_id}.html"
            render_html(store, inv_id, str(dest))
            return {"html": dest.read_text(encoding="utf-8"), "path": str(dest)}
        if action == "request_dynamic_run":
            if _serve is None:
                # A one-shot process exits when this call returns; it
                # cannot own a collector, stop it, fetch guest
                # artifacts or power the VM off, and its store closes
                # under the event callback. Refuse with a reason (DYN-001).
                return {"run_id": None, "status": "refused",
                        "reason": "one_shot_cannot_own_run",
                        "note": "dynamic runs require serve mode "
                                "(malhound-orchestrator serve), which "
                                "keeps one DynamicRunner alive for the "
                                "whole session; a one-shot call would "
                                "lose every runtime event"}
            from .dynamic.profiles import get_profile
            try:
                profile = get_profile(
                    _serve.store, payload["vm_name"],
                    guest_password=payload.get("guest_password", ""))
            except KeyError:
                # Unregistered VM: build an ad-hoc profile from the
                # payload (no guest control possible without credentials).
                profile = VMProfile(
                    name=payload["vm_name"],
                    allow_contained_network=payload.get(
                        "allow_contained_network", False),
                    guest_user=payload.get("guest_user", ""),
                    guest_password=payload.get("guest_password", ""),
                    frida_address=payload.get("frida_address", ""))
            return _serve.dynamic.request_run(payload["sample_id"], profile)
        if action == "stop_dynamic_run":
            runner = _serve.dynamic if _serve is not None \
                else DynamicRunner(store)
            runner.stop_run(payload["run_id"])
            return {"ok": True}
        if action == "timeline":
            runner = _serve.dynamic if _serve is not None \
                else DynamicRunner(store)
            return runner.timeline(
                payload["run_id"], category=payload.get("category"),
                process=payload.get("process"),
                keyword=payload.get("keyword"))
        if action == "export_report":
            dest = payload["dest"]
            if payload.get("format", "html") == "json":
                export_json(store, payload["investigation_id"], dest)
            else:
                render_html(store, payload["investigation_id"], dest)
            return {"dest": dest}
        if action == "export_project":
            from .project import export_project
            dest = export_project(store, payload["investigation_id"],
                                  payload["dest"])
            return {"dest": dest}
        if action == "import_project":
            from .project import import_project
            return import_project(store, payload["src"],
                                  payload.get("name"))
        if action == "claims_audit":
            from .audit import audit_investigation
            return audit_investigation(store, payload["investigation_id"])
        if action == "run_baseline":
            from .baseline import run_baseline
            out = run_baseline(payload["corpus_dir"], payload["dest"])
            return {"dest": payload["dest"],
                    "samples": len(out["samples"])}
        if action == "analyze_memory_dump":
            from .memanalysis import analyze_memory_dump_file
            out = analyze_memory_dump_file(payload["path"])
            if payload.get("sample_id"):
                store.add_finding(
                    payload["sample_id"], "memory", "memory_dump_analysis",
                    {k: v for k, v in out.items() if k != "iocs"}
                    | {"ioc_counts": {k: len(v)
                                      for k, v in out["iocs"].items()}})
            return out
        if action == "link_run_evidence":
            from .correlation.dynamic_links import link_run_evidence
            return {"links": link_run_evidence(store, payload["run_id"])}
        if action == "diff_runs":
            from .correlation.run_diff import diff_runs
            return diff_runs(store, payload["run_id_a"], payload["run_id_b"])
        if action == "compare_samples":
            from .correlation.sample_compare import compare_samples
            ids = payload.get("sample_ids")
            if not ids:
                rows = store.db.execute(
                    "SELECT id FROM samples WHERE investigation_id=?"
                    " ORDER BY id",
                    (payload["investigation_id"],)).fetchall()
                ids = [r["id"] for r in rows]
            if len(ids) < 2:
                return {"available": False,
                        "note": "cross-sample comparison needs at least "
                                "two samples"}
            return {"available": True,
                    "comparison": compare_samples(store, ids)}
        if action == "set_address_note":
            store.set_address_note(payload["sample_id"], payload["address"],
                                   payload["kind"], payload.get("body", ""))
            return {"ok": True}
        if action == "list_address_notes":
            return store.address_notes_for(payload["sample_id"])
        if action == "run_pseudoc":
            # Pseudo-C lifting from the disasm listing. Stage 2 runs when
            # the CFG artifact has per-function block lists: if/else
            # diamonds and single-header while loops are structured, every
            # other construct keeps stage-1 lines. Stage 1 (straight-line
            # + calls only) is the fallback without block data.
            # Unrecognized instructions are preserved as asm comments,
            # never dropped.
            from .pseudoc import lift_function, structure_function
            sid = payload["sample_id"]
            art = store.root / "artifacts" / f"sample-{sid}-disasm.json"
            if not art.exists():
                return {"available": False,
                        "note": "run run_disassembly first to produce the "
                                "instruction listing artifact"}
            insns = json.loads(art.read_text(encoding="utf-8"))
            imports = None
            try:
                raw = sample_bytes(store, sid)
                if raw[:2] == b"MZ":
                    from .core import parse_pe
                    from .graphsem import iat_map
                    imports = iat_map(raw, parse_pe(raw).structure)
            except Exception:
                imports = None  # optional: IAT calls stay as comments
            cfg_art = store.root / "artifacts" / f"sample-{sid}-cfg.json"
            cfg = None
            if cfg_art.exists():
                cfg = json.loads(cfg_art.read_text(encoding="utf-8"))
            functions = (cfg or {}).get("functions", [])
            block_fns = [f for f in functions
                         if isinstance(f, dict) and f.get("blocks")]
            only = payload.get("function_va")
            # A whole-sample lift is capped so the view opens on a big
            # binary instead of hanging: lifting every function of a
            # 1.4 MB /bin/bash did not finish in two minutes. One function
            # at a time (function_va, which the GUI sends when a function
            # is opened) is never capped, and a capped answer says how many
            # it lifted out of how many.
            limit = int(payload.get("limit") or 300)
            out = {}
            lifted_total = 0
            if block_fns:
                lifted_total = len(block_fns)
                if not only:
                    block_fns = block_fns[:limit]
                for f in block_fns:
                    st = int(f["va"], 16)
                    name = f"sub_{st:08X}"
                    if only and only.lower() not in (name.lower(),
                                                     f["va"].lower()):
                        continue
                    out[name] = structure_function(
                        name, f["blocks"], cfg["blocks"], cfg["edges"],
                        jump_tables=cfg.get("jump_tables"),
                        imports=imports)
                stage = 2
                limitations = [
                    "control-flow structuring covers if/else diamonds "
                    "(nested, multi-block arms), early-return guards, "
                    "single-header while and do-while loops; other "
                    "shapes (for-loops, irreducible flow) keep "
                    "stage-1 lines; jump tables surface as switch "
                    "comments naming the table and case count",
                    "no type recovery; all values unknown-width ints",
                    "unrecognized instructions preserved as asm comments",
                ]
            else:
                if not functions:
                    # fall back to one block from the entry
                    functions = [insns[0]["va"]] if insns else []
                starts = sorted(
                    int(f if isinstance(f, str) else f["va"], 16)
                    for f in functions)
                lifted_total = len(starts)
                # One pass over the listing instead of one scan per
                # function: the per-function filter was quadratic, which on
                # a 200k-instruction listing is minutes of work.
                import bisect
                vas = [int(x["va"], 16) for x in insns]
                by_fn: dict[str, list] = {}
                for i, st in enumerate(starts):
                    lo = bisect.bisect_left(vas, st)
                    hi = (bisect.bisect_left(vas, starts[i + 1])
                          if i + 1 < len(starts) else len(insns))
                    by_fn[f"sub_{st:08X}"] = insns[lo:hi]
                for name, chunk in by_fn.items():
                    if only and only.lower() not in (name.lower(),
                                                     chunk[0]["va"].lower()
                                                     if chunk else ""):
                        continue
                    out[name] = lift_function(name, chunk,
                                              imports=imports)
                stage = 1
                limitations = [
                    "straight-line + calls only; no control-flow "
                    "structuring (no CFG block data for this sample)",
                    "no type recovery; all values unknown-width ints",
                    "unrecognized instructions preserved as asm comments",
                ]
            capped = bool(lifted_total and len(out) < lifted_total
                          and not only)
            if capped:
                limitations = limitations + [
                    f"lifted {len(out)} of {lifted_total} functions: a "
                    f"whole-sample lift stops at {limit} so the view opens; "
                    "open a function to lift it, or pass a larger limit"]
            store.add_finding(sid, "disasm", "pseudoc", {
                "stage": stage,
                "functions": list(out),
                "lifted": len(out),
                "total": lifted_total,
                "capped": capped,
                "limitations": limitations})
            return {"available": True, "stage": stage, "pseudocode": out,
                    "lifted": len(out), "total": lifted_total,
                    "capped": capped, "limitations": limitations}
        if action == "list_jobs":
            return store.jobs()
        return {"error": f"unknown action: {action}"}
    finally:
        if _serve is None:
            store.close()


def handle_serve_message(ctx: ServeContext, msg: dict[str, Any]) -> Any:
    """One serve-mode message. Long actions are submitted to the
    JobRunner (returning a job id immediately); dynamic actions use the
    session's single DynamicRunner; everything else runs synchronously
    through dispatch on the shared store."""
    action = msg["action"]
    payload = dict(msg.get("payload") or {})
    if action == "cancel_job":
        return {"canceled": ctx.jobs.cancel(int(payload["job_id"]))}
    if action in LONG_ACTIONS:
        kind, fn = LONG_ACTIONS[action]
        job_id = ctx.jobs.submit(
            kind, "sample", payload["sample_id"],
            lambda ctx_, fn=fn, payload=payload: fn(ctx_.store, ctx_, payload))
        return {"job_id": job_id, "status": "running"}
    return dispatch(action, payload, _serve=ctx)


def serve_main() -> int:
    """Long-running JSON-lines mode: one request per stdin line
    ({"id": ..., "action": ..., "payload": {...}}), one response per
    stdout line ({"id": ..., "ok": true, "result": ...} or ok:false with
    an error). This is the mode the Tauri sidecar uses; analysis jobs
    run on worker threads and are cancellable via cancel_job."""
    store = _store({})
    # One reap per process start (MH1-JOB-001): jobs still marked
    # pending/running belong to a process that is gone. Doing this per
    # dispatch used to mark live jobs 'interrupted' (X-2).
    store.reap_interrupted_jobs()
    ctx = ServeContext(store)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg_id = None
        try:
            msg = json.loads(line)
            msg_id = msg.get("id")
            result = handle_serve_message(ctx, msg)
            out = {"id": msg_id, "ok": True, "result": result}
        except Exception as exc:
            out = {"id": msg_id, "ok": False, "error": str(exc)}
        sys.stdout.write(json.dumps(out, default=str) + "\n")
        sys.stdout.flush()
    store.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv
    if len(argv) < 2:
        print(__doc__)
        return 2
    if argv[1] == "call":
        if len(argv) != 4:
            print("usage: malhound-orchestrator call <action> <json>", file=sys.stderr)
            return 2
        try:
            payload = json.loads(argv[3])
        except json.JSONDecodeError as exc:
            print(json.dumps({"error": f"bad json payload: {exc}"}))
            return 2
        result = dispatch(argv[2], payload, reap_on_open=True)
        print(json.dumps(result, default=str))
        return 0
    if argv[1] == "serve":
        return serve_main()
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

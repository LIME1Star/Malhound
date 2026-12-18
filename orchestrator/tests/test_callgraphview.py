"""The selective call-graph view: bounded, nearest-first, honest about gaps."""
from __future__ import annotations

import json

from malhound.callgraphview import MAX_DEPTH, select_view


def _cfg(n_functions=12, chain=3):
    """A chain of functions, each calling the next, plus an unresolved call."""
    functions, blocks, edges = [], [], []
    for i in range(n_functions):
        va = f"0x{0x1000 + i * 0x40:x}"
        b0 = f"0x{0x1000 + i * 0x40:x}"
        b1 = f"0x{0x1000 + i * 0x40 + 0x10:x}"
        functions.append({"va": va, "blocks": [b0, b1]})
        blocks.extend([{"start": b0, "end": b0}, {"start": b1, "end": b1}])
        if i + 1 < n_functions and i < chain:
            edges.append({"from": b1, "to": f"0x{0x1000 + (i + 1) * 0x40:x}",
                          "type": "call"})
        if i == 0:
            edges.append({"from": b1, "to": "0x-1", "type": "call"})
    return {"functions": functions, "blocks": blocks, "edges": edges,
            "semantics": {"functions": {
                functions[0]["va"]: {"summary": "writes a file",
                                     "categories": ["file"],
                                     "apis": {"file": ["CreateFileW"]},
                                     "confidence": "inferred"}}}}


def _star(n):
    """Function 0 calls every other function: a wide, cap-biting shape."""
    functions, blocks, edges = [], [], []
    for i in range(n):
        va = f"0x{0x1000 + i * 0x40:x}"
        functions.append({"va": va, "blocks": [va]})
        blocks.append({"start": va, "end": va})
        if i:
            edges.append({"from": "0x1000", "to": va, "type": "call"})
    return {"functions": functions, "blocks": blocks, "edges": edges,
            "semantics": {"functions": {}}}


def test_view_is_bounded_and_names_the_focus():
    out = select_view(_cfg(), focus="0x1000", depth=1, node_cap=3)
    assert out["available"] is True
    assert out["focus"] == "0x1000"
    assert len(out["nodes"]) <= 3
    assert out["nodes"][0]["va"] == "0x1000"


def test_nearest_functions_are_kept_when_the_cap_bites():
    out = select_view(_star(20), focus="0x1000", depth=1, node_cap=2)
    assert [n["va"] for n in out["nodes"]] == ["0x1000", "0x1040"]


def test_omissions_are_counted_not_implied():
    cfg = _star(30)
    out = select_view(cfg, focus="0x1000", depth=2, node_cap=5)
    t = out["totals"]
    assert t["functions_in_artifact"] == 30
    assert t["functions_in_view"] == 5
    assert t["not_reachable_within_depth"] == 30 - t["functions_reachable_within_depth"]
    assert t["callees_undrawn"] == 25
    assert out["complete"] is False
    assert "of 30 functions drawn" in out["note"]
    assert "further callees not drawn" in out["note"]
    assert "not reachable" in out["note"]


def test_depth_is_clamped_and_a_small_graph_can_be_complete():
    cfg = _cfg(3, chain=2)
    out = select_view(cfg, focus="0x1000", depth=99, node_cap=24)
    assert out["depth"] == MAX_DEPTH
    assert out["totals"]["functions_in_view"] == 3
    assert out["complete"] is True


def test_edges_only_join_functions_in_the_view():
    out = select_view(_star(20), focus="0x1000", depth=1, node_cap=2)
    shown = {n["va"] for n in out["nodes"]}
    assert all(e["from"] in shown and e["to"] in shown for e in out["edges"])


def test_unresolved_calls_stay_attached_to_their_function():
    out = select_view(_cfg(), focus="0x1000", depth=1)
    assert out["nodes"][0]["unresolved_calls"] == 1


def test_semantics_travel_with_the_node_that_owns_them():
    out = select_view(_cfg(), focus="0x1000", depth=1)
    assert out["nodes"][0]["categories"] == ["file"]
    assert out["nodes"][0]["summary"] == "writes a file"


def test_direction_in_only_follows_callers():
    out = select_view(_cfg(), focus="0x1040", depth=1, direction="in")
    assert {n["va"] for n in out["nodes"]} == {"0x1040", "0x1000"}


def test_unknown_focus_is_refused_by_name():
    out = select_view(_cfg(), focus="0xdead")
    assert out["available"] is False
    assert "0xdead" in out["note"]


def test_empty_artifact_says_what_to_do():
    out = select_view({"functions": []})
    assert out["available"] is False
    assert "recursive disasm" in out["note"]


def test_view_payload_stays_small_on_a_large_graph():
    """The point of the selection: a small payload for a big artifact."""
    cfg = _star(5_000)
    out = select_view(cfg, focus="0x1000", depth=2, node_cap=24)
    size = len(json.dumps(out, separators=(",", ":")).encode())
    assert size < 100_000, size
    assert out["totals"]["functions_in_artifact"] == 5_000
    assert out["totals"]["functions_in_view"] == 7
    assert out["totals"]["callees_undrawn"] == 4_993
    assert out["totals"]["callees_drawn"] == 6


def test_dispatch_serves_the_view(tmp_path):
    from malhound.cli import dispatch
    from tests.test_orchestrator import make_min_pe
    d = str(tmp_path / "data")
    inv = dispatch("create_investigation", {"name": "cg", "data_dir": d})["id"]
    pe = make_min_pe(tmp_path / "cg.exe")
    sid = dispatch("import_sample", {"investigation_id": inv, "path": str(pe),
                                     "data_dir": d})["sample_id"]
    art = tmp_path / "data" / "artifacts" / f"sample-{sid}-cfg.json"
    art.parent.mkdir(parents=True, exist_ok=True)
    art.write_text(json.dumps(_cfg()), encoding="utf-8")
    out = dispatch("get_call_graph",
                   {"sample_id": sid, "data_dir": d, "function_va": "0x1000",
                    "depth": 1})
    assert out["available"] is True
    assert out["focus"] == "0x1000"
    assert out["totals"]["functions_in_artifact"] == 12
    # the whole artifact is still served whole by get_cfg: no schema change
    whole = dispatch("get_cfg", {"sample_id": sid, "data_dir": d})
    assert whole["available"] is True and len(whole["functions"]) == 12


def test_node_summary_comes_from_the_functions_own_blocks():
    cfg = _cfg()
    cfg["semantics"] = {"blocks": {
        "0x1010": {"is_decision": True, "behaviors": [
            {"api": "CreateFileW", "category": "file",
             "confidence": "observed"}]},
        "0x1000": {"is_loop_head": True, "behaviors": []},
    }}
    out = select_view(cfg, focus="0x1000", depth=0)
    n = out["nodes"][0]
    assert n["blocks"] == 2
    assert "1 loop" in n["summary"] and "1 decision" in n["summary"]
    assert "CreateFileW" in n["summary"]
    assert n["categories"] == ["file"]
    assert n["confidence"] == "observed"


def test_a_function_with_no_recorded_behavior_says_only_what_is_known():
    cfg = _cfg()
    cfg["semantics"] = {"functions": {}}
    out = select_view(cfg, focus="0x1000", depth=0)
    assert out["nodes"][0]["summary"] == "2 blocks"
    assert out["nodes"][0]["categories"] == []
    assert out["nodes"][0]["confidence"] == "inferred"


def test_the_chosen_function_count_changes_the_selection_and_the_counts():
    """The control the user asked for: more functions, fewer omissions."""
    cfg = _star(60)
    small = select_view(cfg, focus="0x1000", depth=1, node_cap=4,
                        caller_cap=2, callee_cap=1)
    big = select_view(cfg, focus="0x1000", depth=1, node_cap=24,
                      caller_cap=4, callee_cap=19)
    assert len(small["nodes"]) < len(big["nodes"])
    assert small["totals"]["callees_drawn"] == 1
    assert big["totals"]["callees_drawn"] == 19
    assert small["totals"]["callees_undrawn"] > big["totals"]["callees_undrawn"]
    assert "58 further callees not drawn" in small["note"]
    assert "40 further callees not drawn" in big["note"]


def test_even_the_largest_choice_stays_far_under_the_handover_cap():
    cfg = _star(5_000)
    big = select_view(cfg, focus="0x1000", depth=3, node_cap=100,
                      caller_cap=4, callee_cap=95)
    size = len(json.dumps(big, separators=(",", ":")).encode())
    assert size < 1_000_000, size
    assert big["totals"]["functions_in_view"] == 96  # 95 callees + the focus


def test_behaviour_bearing_callees_are_drawn_before_plain_ones():
    cfg = _star(10)
    cfg["semantics"] = {"blocks": {"0x1240": {"behaviors": [
        {"api": "CreateFileW", "category": "file", "confidence": "observed"}]}}}
    out = select_view(cfg, focus="0x1000", depth=1, node_cap=4,
                      caller_cap=0, callee_cap=1)
    assert [n["va"] for n in out["nodes"]] == ["0x1000", "0x1240"]


# --- instruction detail is fetched, not carried ---------------------------

def _cfg_with_instructions():
    cfg = _cfg()
    cfg["blocks"] = [
        {"start": "0x1000", "end": "0x1010", "instruction_count": 2,
         "instructions": [
             {"va": "0x1000", "bytes": "4889e5", "mnemonic": "mov",
              "operands": "rbp, rsp"},
             {"va": "0x1003", "bytes": "90", "mnemonic": "nop",
              "operands": ""}]},
        {"start": "0x1010", "end": "0x1010", "instruction_count": 1,
         "instructions": [{"va": "0x1010", "bytes": "c3",
                           "mnemonic": "ret", "operands": ""}]},
    ]
    cfg["semantics"] = {"blocks": {"0x1000": {"title": "Function start",
                                              "kind": "entry",
                                              "confidence": "inferred"}}}
    return cfg


def test_the_graph_view_carries_no_instructions():
    out = select_view(_cfg_with_instructions(), focus="0x1000", depth=1)
    blob = json.dumps(out)
    assert "mov" not in blob and "4889e5" not in blob
    assert "instructions" not in blob


def test_detail_returns_one_blocks_instructions():
    from malhound.callgraphview import block_detail
    out = block_detail(_cfg_with_instructions(), "0x1000")
    assert out["available"] is True
    assert [i["mnemonic"] for i in out["block"]["instructions"]] == ["mov", "nop"]
    assert out["label"]["title"] == "Function start"
    assert out["payload_bytes"] < 5_000


def test_detail_is_capped_and_refuses_rather_than_truncating():
    from malhound.callgraphview import block_detail
    cfg = _cfg_with_instructions()
    cfg["blocks"][0]["instructions"] = [
        {"va": f"0x{0x1000 + i:x}", "bytes": "90" * 2000,
         "mnemonic": "nop", "operands": ""} for i in range(200)]
    out = block_detail(cfg, "0x1000", cap=50_000)
    assert out["available"] is False and out["oversize"] is True
    assert out["payload_bytes"] > 50_000
    assert "instructions" not in out


def test_detail_for_an_unknown_block_says_so():
    from malhound.callgraphview import block_detail
    out = block_detail(_cfg_with_instructions(), "0xdead")
    assert out["available"] is False and "0xdead" in out["note"]


def test_summary_carries_no_instructions_either():
    from malhound.callgraphview import summarize
    out = summarize(_cfg_with_instructions())
    blob = json.dumps(out)
    assert "4889e5" not in blob
    assert out["counts"]["blocks"] == 2
    assert out["counts"]["functions"] == 12


def test_the_combined_view_budget_covers_summary_selection_and_detail():
    """What the viewer holds at once: summary + selection + open detail."""
    from malhound.callgraphview import (VIEW_CAP, block_detail,
                                        combined_bytes, summarize)
    cfg = _star(5_000)
    cfg["blocks"] = [{"start": "0x1000", "end": "0x1000",
                      "instruction_count": 3,
                      "instructions": [{"va": "0x1000", "bytes": "90",
                                        "mnemonic": "nop", "operands": ""}] * 3}]
    summary = summarize(cfg)
    view = select_view(cfg, focus="0x1000", depth=2, node_cap=100,
                       caller_cap=4, callee_cap=95)
    detail = block_detail(cfg, "0x1000")
    total = combined_bytes(summary, view, detail)
    assert total < VIEW_CAP, total
    # the sum is of exactly these three answers, nothing else
    assert total == (len(json.dumps(summary, separators=(",", ":")).encode())
                     + len(json.dumps(view, separators=(",", ":")).encode())
                     + len(json.dumps(detail, separators=(",", ":")).encode()))
    assert view["payload_bytes"] > 0 and detail["payload_bytes"] > 0


def test_a_selection_over_the_budget_is_refused_not_trimmed(monkeypatch=None):
    import malhound.callgraphview as cgv
    cfg = _star(200)
    small_cap = 1_000
    out = cgv.select_view(cfg, focus="0x1000", depth=1, node_cap=100,
                          caller_cap=4, callee_cap=95, )
    # a normal selection fits; now force a tiny budget by monkeypatching
    old = cgv.VIEW_CAP
    try:
        cgv.VIEW_CAP = small_cap
        out = cgv.select_view(cfg, focus="0x1000", depth=1, node_cap=100,
                              caller_cap=4, callee_cap=95)
    finally:
        cgv.VIEW_CAP = old
    assert out["available"] is False and out["oversize"] is True
    assert out["payload_bytes"] > small_cap
    assert "nodes" not in out


def test_each_part_fits_alone_but_the_sum_is_refused():
    """The boundary the combined budget exists for."""
    from malhound.callgraphview import bundle_view
    cfg = _star(400)
    cfg["blocks"] = [{"start": "0x1000", "end": "0x1000",
                      "instruction_count": 2,
                      "instructions": [{"va": "0x1000", "bytes": "90" * 40,
                                        "mnemonic": "nop", "operands": ""}] * 2}]
    ok = bundle_view(cfg, focus="0x1000", node_cap=40, caller_cap=4,
                     callee_cap=35, detail_block="0x1000", cap=40_000_000)
    parts = ok["parts"]
    cap = max(parts.values()) + 10          # each part fits under this
    assert all(v < cap for v in parts.values()), parts
    assert sum(parts.values()) > cap        # together they do not
    out = bundle_view(cfg, focus="0x1000", node_cap=40, caller_cap=4,
                      callee_cap=35, detail_block="0x1000", cap=cap)
    assert out["available"] is False and out["oversize"] is True
    assert out["parts"] == parts
    assert out["payload_bytes"] == sum(parts.values())
    assert "over the" in out["note"]
    assert "view" not in out and "summary" not in out


def test_the_bundle_under_the_real_cap_is_served_whole():
    from malhound.callgraphview import bundle_view
    cfg = _star(400)
    cfg["blocks"] = [{"start": "0x1000", "end": "0x1000",
                      "instruction_count": 1,
                      "instructions": [{"va": "0x1000", "bytes": "90",
                                        "mnemonic": "nop", "operands": ""}]}]
    out = bundle_view(cfg, focus="0x1000", node_cap=12, caller_cap=3,
                      callee_cap=8, detail_block="0x1000")
    assert out["available"] is True
    assert out["payload_bytes"] == sum(out["parts"].values())
    assert out["payload_bytes"] < out["view_cap"]


def test_entire_graph_covers_every_function_and_resolved_call():
    from malhound.callgraphview import select_all
    cfg = _star(60)
    out = select_all(cfg)
    assert out["available"] is True and out["mode"] == "all"
    assert out["totals"]["functions_in_view"] == 60
    assert out["totals"]["resolved_call_edges"] == 59
    assert out["complete"] is True
    assert "every function" in out["note"]
    assert "instruction" in out["note"]


def test_entire_graph_refuses_over_the_budget_with_a_fallback():
    from malhound.callgraphview import select_all
    cfg = _star(400)
    out = select_all(cfg, cap=1_000)
    assert out["available"] is False and out["oversize"] is True
    assert out["payload_bytes"] > 1_000
    assert out["fallback"] and "function count" in out["fallback"]
    assert "nodes" not in out


def test_dispatch_serves_the_entire_graph_when_asked(tmp_path):
    from malhound.cli import dispatch
    from tests.test_orchestrator import make_min_pe
    d = str(tmp_path / "data")
    inv = dispatch("create_investigation", {"name": "all", "data_dir": d})["id"]
    pe = make_min_pe(tmp_path / "all.exe")
    sid = dispatch("import_sample", {"investigation_id": inv, "path": str(pe),
                                     "data_dir": d})["sample_id"]
    art = tmp_path / "data" / "artifacts" / f"sample-{sid}-cfg.json"
    art.parent.mkdir(parents=True, exist_ok=True)
    art.write_text(json.dumps(_star(30)), encoding="utf-8")
    out = dispatch("get_call_graph", {"sample_id": sid, "data_dir": d,
                                      "mode": "all"})
    assert out["mode"] == "all"
    assert out["totals"]["functions_in_view"] == 30


def test_the_bundle_carries_the_entire_graph_and_counts_it_once():
    from malhound.callgraphview import bundle_view
    cfg = _star(60)
    out = bundle_view(cfg, mode="all")
    assert out["available"] is True and out["mode"] == "all"
    assert out["view"]["mode"] == "all"
    assert out["view"]["totals"]["functions_in_view"] == 60
    assert out["parts"]["summary"] > 0 and out["parts"]["selection"] > 0
    assert out["payload_bytes"] == sum(out["parts"].values())
    assert out["payload_bytes"] == out["view"]["payload_bytes"] + \
        out["parts"]["summary"]


def test_the_entire_graph_is_refused_when_summary_plus_selection_crosses_the_cap():
    from malhound.callgraphview import bundle_view
    cfg = _star(400)
    # Measure the pieces first, then set a cap each piece fits under alone
    # but the sum does not: the case three separate calls cannot catch.
    whole = bundle_view(cfg, mode="all", cap=40_000_000)
    assert whole["available"] is True
    cap = max(whole["parts"].values()) + 10
    assert all(v < cap for v in whole["parts"].values())
    assert sum(whole["parts"].values()) > cap
    out = bundle_view(cfg, mode="all", cap=cap)
    assert out["available"] is False and out["oversize"] is True
    assert out["stage"] == "total"
    assert out["parts"] == whole["parts"]
    assert out["payload_bytes"] == sum(out["parts"].values()) > cap
    assert out["fallback"] and "function count" in out["fallback"]
    assert "view" not in out and "summary" not in out


def test_an_entire_graph_over_the_cap_is_refused_at_the_selection():
    from malhound.callgraphview import bundle_view
    cfg = _star(400)
    out = bundle_view(cfg, mode="all", cap=1_000)
    assert out["available"] is False and out["oversize"] is True
    assert out["stage"] == "selection"
    assert out["parts"]["selection"] > 1_000
    assert "Entire graph" in out["fallback"]
    assert "nodes" not in out


def test_dispatch_serves_one_bundle_for_summary_selection_and_detail(tmp_path):
    from malhound.cli import dispatch
    from tests.test_orchestrator import make_min_pe
    d = str(tmp_path / "data")
    inv = dispatch("create_investigation", {"name": "b", "data_dir": d})["id"]
    pe = make_min_pe(tmp_path / "b.exe")
    sid = dispatch("import_sample", {"investigation_id": inv, "path": str(pe),
                                     "data_dir": d})["sample_id"]
    cfg = _star(30)
    cfg["blocks"][0] = {"start": "0x1000", "end": "0x1000",
                        "instruction_count": 2,
                        "instructions": [
                            {"va": "0x1000", "bytes": "90", "mnemonic": "nop",
                             "operands": ""}] * 2}
    art = tmp_path / "data" / "artifacts" / f"sample-{sid}-cfg.json"
    art.parent.mkdir(parents=True, exist_ok=True)
    art.write_text(json.dumps(cfg), encoding="utf-8")
    out = dispatch("get_graph_bundle",
                   {"sample_id": sid, "data_dir": d, "function_va": "0x1000",
                    "node_cap": 12, "detail_block": "0x1000"})
    assert out["available"] is True
    assert out["summary"]["available"] is True
    assert out["view"]["focus"] == "0x1000"
    assert out["detail"]["block"]["instruction_count"] == 2
    assert out["payload_bytes"] == sum(out["parts"].values())
    assert out["view_cap"] == 40_000_000
    whole = dispatch("get_graph_bundle",
                     {"sample_id": sid, "data_dir": d, "mode": "all"})
    assert whole["available"] is True and whole["view"]["mode"] == "all"
    assert whole["view"]["totals"]["functions_in_view"] == 30


def test_an_entry_with_no_edges_does_not_leave_the_view_empty():
    """An ELF artifact's first function is the file's entry thunk (a push and
    a jmp through the GOT) with no call edges, so the Call graph tab opened
    on one node with nothing around it on every Linux binary. The default
    focus moves to the function with the most resolved call edges and says
    that is what it did."""
    functions, blocks, edges = [], [], []
    # 0x1000: the entry thunk, no edges at all.
    for va in ("0x1000", "0x2000", "0x3000", "0x4000"):
        blocks.append({"start": va, "end": va})
        functions.append({"va": va, "blocks": [va]})
    edges.append({"from": "0x2000", "to": "0x3000", "type": "call"})
    edges.append({"from": "0x2000", "to": "0x4000", "type": "call"})
    cfg = {"functions": functions, "blocks": blocks, "edges": edges,
           "semantics": {"functions": {}}}

    out = select_view(cfg)
    assert out["focus"] == "0x2000"
    assert out["focus_choice"] == "most-connected"
    assert len(out["nodes"]) == 3 and len(out["edges"]) == 2

    # An explicit focus is never overridden.
    asked = select_view(cfg, focus="0x1000")
    assert asked["focus"] == "0x1000"
    assert asked["focus_choice"] == "requested"

    # When the entry does have edges, it stays the anchor.
    cfg2 = json.loads(json.dumps(cfg))
    cfg2["edges"].append({"from": "0x1000", "to": "0x2000", "type": "call"})
    entry = select_view(cfg2)
    assert entry["focus"] == "0x1000"
    assert entry["focus_choice"] == "entry"

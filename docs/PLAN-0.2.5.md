# Plan 0.2.5: the graph only

Objective (Lime): a non-experienced analyst can understand the output by reading the graph alone.
Scope: graph views only (function CFG graph and the call graph). No other feature work.

## Risks and flaws first
1. "A novice understands" cannot be proven without novices. I have none. The plan uses proxy metrics (below) plus a fixed question checklist whose answers are checked against ground truth from the code. A real novice test is NOT part of this plan and the report will say so.
2. Plain-language labels are interpretations. Every label must carry its evidence (the instructions/API calls behind it) and a confidence tag (observed / inferred / unknown). No label without evidence; unknown stays "unknown".
3. Static only. A graph cannot show what a packed or encrypted function does at run time. Those nodes show "not analysable statically", never a guess.
4. Behavior-by-API mapping is a table I write by hand. It will be incomplete. Coverage is reported as a number per sample.
5. Big functions (123+ blocks) stay hard to read even with grouping. Edges behind nodes remain a known flaw until phase G3.
6. Only two real samples on hand (benign PuTTY, one unknown PE). Risk of overfitting; no family claims.
7. Time estimate is rough; the graph work touches layout, data, and rendering at once.

## Measurable definition ("readable by a novice")
Per function graph, on the real samples:
- M1 label coverage: 100% of nodes have a plain-language title (no raw addresses as the only name). Target 100%.
- M2 behavior coverage: share of API call sites mapped to a behavior label (file, network, registry, process, crypto, memory, anti-analysis, other). Reported per sample; target at least 80% of resolved import calls.
- M3 evidence link: 100% of labels open the underlying instructions / API names / strings.
- M4 confidence: 100% of labels carry observed / inferred / unknown. Zero unlabelled claims.
- M5 size at a glance: a function with more than 25 blocks opens collapsed to at most 15 visible items (groups), never a dense full graph.
- M6 edge quality: zero edges drawn behind nodes in the 12-block and 123-block fixtures (checked by an automated geometry test, plus screenshots at 1536x869).
- M7 question checklist (answered from the screenshot alone, verified against code): where does it start, where does it end, where is the loop, which blocks touch network/files/registry/processes, what is the likely purpose (with confidence), what is unknown. 6 questions per sample function; target 6/6 answerable on 5 sampled functions per sample. Scored by me, so it is a self-check, not a novice study.

## Phases (build immediately, one report per phase)
- G1 Plain-language node names and behavior labels: API-to-behavior table, block title generator (e.g. "Opens a file (CreateFileW)", "Loop: repeat until counter ends", "Checks a condition"), confidence + evidence per label, M1/M2/M3/M4 measured. ~1.5 h
- G2 Grouping and collapsing: merge straight-line chains and low-information blocks into groups, collapse big functions to M5, expand on click, legend. ~1.5 h
- G3 Edge routing: dummy nodes for long edges, no edges behind nodes (M6), clearer branch colours and true/false labels, minimap. ~1.5 h
- G4 Call graph level view: functions as nodes, behavior badges rolled up from G1, imports as leaf nodes, click to drill into the function graph, evidence-linked. ~1.5 h
- G5 Novice readability pass: legend, plain-language summary header per function, reading-order hints, M7 checklist on both samples, screenshots at 1536x869, docs. ~1 h
Total estimate: 7 h. No release publish without telling Main first; version bump to 0.2.5 only at the end.

## Rules kept
Static only, no payload execution; indicators are never proof; honest confidence labels; no fake data; small real commits; flaws first in every report.

## Results (G5 self-check, scripts/m7_check.py)
Sampling is rule-based: largest function, largest with a behavior, median with a behavior, a 8-12 block function without one, smallest with 3+ blocks (plus fill if needed).
- Unknown PE and PuTTY: 30/30 questions "answerable" each, where answerable means the graph gives a concrete answer or states there is none.
- That number is weak. Only 2 of 5 functions per sample get a concrete purpose in Q5 (the rest say "No recognised system behavior"). The largest function in each sample (123 and 433 blocks) is among those with little or no purpose. This is the real limit: most calls are unnamed.
- PuTTY: 0x14006d68a is labelled "Anti-analysis" only because it calls GetTickCount. This is a benign program, so the label is a capability hint and can mislead.
- Scored by the author. No novice read the graph.

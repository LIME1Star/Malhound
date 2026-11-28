# Changelog

## 0.2.5 (draft build, graph only)

Features
- Graph nodes carry plain-language titles with observed/inferred/unknown chips and a "why this label" evidence panel. API behaviors come from a fixed ~400-entry table (exact names only). Capability, not proof of intent.
- Decision and plain-block titles are produced only when the instructions support them; otherwise a generic title is used. Loop labels need a real back edge.
- Long functions (over 25 blocks) open as an overview of at most 15 nodes, with hidden counts. "Show all" opens everything.
- Edge routing: forward edges no longer pass behind nodes (seeded geometry test, 8 random graphs x 60 nodes). Back edges are still side curves. Minimap when part of the graph is off-screen.
- New "Call graph" tab: callers and callees of the selected function, behaviors rolled up from callees shown separately as "via". Indirect calls are counted, never drawn.
- Legend ("?") and a reading-order summary for each function.
- scripts/m7_check.py: self-check of 6 questions on 5 functions per sample. A self-check, not a novice study.

Measured
- Calls mapped to a behavior: unknown PE 166/190 (87%), PuTTY 704/931 (76%).
- Unresolved indirect calls: unknown PE 96, PuTTY 1457.

Known open
- Most internal and indirect calls are unnamed, so most blocks have no behavior label.
- Overview hides blocks by rule. A group's evidence panel shows only its representative block.
- Call graph tab and minimap have no automated GUI test (screenshots only). The Tauri shell was not launched in development.

## 0.2.0 (unreleased)

Fixes
- Coverage memory: coverage is now a set of address ranges (MH-018).
- Timeline view rendered a nonexistent field and showed blank rows on real runs; rewritten.
- Baseline "structured" metric counted `if (c) goto` as structured; now strict.

Features
- Frida hooks decode path, command line, registry name/subkey and IPv4/IPv6 host:port (MH-017). Implemented, untested on a real VM. Registry key handles are not resolved to full paths.
- CFG graph layout rewritten (barycenter ordering, back-edge routing), Fit has a 25% floor. Known flaw: long edges pass behind nodes.
- Pseudo-C: better condition lifting, `&&`/`||` contraction, explicit `goto` with labels, closed-loop `while`, for/switch recovery. On the one real sample for-loops matched 0 and switch 0 of 3 tables.
- Timeline view: category chips, keyword and partial/error filters, relative time, expandable args.
- CI runs GUI node tests.

Measured (one real sample, ground truth unknown): 44 of 110 non-thunk functions fully structured (40%, goto not counted). See docs/ACCURACY-BASELINE.md.

Known open
- Recursive disassembly of a ~1 MB PE (PuTTY) takes over 110 s.
- No licensed known-sample corpus; detection accuracy not established.

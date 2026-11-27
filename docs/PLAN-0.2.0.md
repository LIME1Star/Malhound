# MALHOUND 0.2.0 plan

Rules: static analysis only, no sample executed on the host, small commits with a test each, honest labels (`implemented, untested on a real VM` where it applies). No release is published without the owner's go-ahead.

## In scope (needs no VM and no Windows machine)
1. P1 Audit leftovers
   - MH-017: Frida hooks decode high-value arguments (file path, registry key, host/port, command line). Labeled implemented, untested on a real VM; tested against fake events and the script text.
   - MH-018 (memory part): disassembler coverage set stored as address ranges instead of a set of ints; test with a large synthetic range.
2. P2 Graph view (M4): per-function CFG rendering in the GUI, verified at 1536x869.
3. P3 Pseudo-C quality (M3): for-loops, switch structuring from jump tables; per-binary structuring percentage measured and reported, not asserted.
4. P4 Runtime timeline polish (M4): grouping, filtering, empty states.
5. P5 Accuracy baseline report (M6): scripted run on the samples available here, report in docs/ with confidence labels. Gap stays: the licensed corpus is not stored.
6. P6 Version 0.2.0 bump, changelog, docs update. No publish; I ask first.

## Out of scope (blocked on the owner's hardware or decisions)
- M1 real VM runs, M2 first launch on real Windows, code-signing certificate.

## Estimate
About 5 to 6 hours total: P1 45 min, P2 90 min, P3 90 min, P4 45 min, P5 45 min, P6 20 min. One report per phase.

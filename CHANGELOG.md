# Changelog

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

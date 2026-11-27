# Accuracy baseline (0.2.0)

Measured with `run_baseline` machinery (`orchestrator/malhound/baseline.py`), static analysis only.

## What was measured

| Sample | Result |
|---|---|
| Unknown PE (sha256 eceb2f25...b414), ground truth unknown, no family claim | measured, below |
| PuTTY 64-bit (sha256 d01fdb5a...6c87), benign | measured, below (31 s) |

## Unknown PE (9.3 s)
- 43505 strings, 125 functions, 1667 blocks, 3 jump tables.
- IOC candidates (indicators, not proof): 1 IPv4, 3 BTC-like strings, 2 paths, 43 filenames, 7 domains.
- Pseudo-C structuring, strict (a `goto` is not structure):
  - thunks 15, excluded
  - fully structured 44 of 110 = **40%**
  - goto-only 40, partial 23, none 3
  - 561 branches lowered to explicit goto, 53 left as raw asm branches.
- The earlier "72 of 125 (57%)" counted `if (c) goto` as structured. It was inflated; 40% is the strict figure.

## PuTTY 64-bit, benign (31 s)
- 23211 strings, 2422 functions, 31629 blocks, 0 jump tables found.
- Strict structuring: 23 thunks excluded; fully structured 867 of 2399 = **36.1%**; goto-only 388, partial 719, none 425; 12459 gotos, 3560 raw asm branches.
- IOC candidates on a BENIGN binary: 17 URLs, 1 IPv4, 29 emails, 14 domains, 48 filenames. These are strings in a legitimate program, i.e. indicator noise; they confirm indicators must not be read as proof. No precision figure computed.
- Before the 0.2.0 perf fixes this run did not finish in 110 s (block split and per-function index rebuilds were quadratic). CFG 45 s -> 8 s, structuring about 12 min -> 24 s, identical output hashes.

## Gaps
- One benign sample and one unknown-ground-truth sample. Detection accuracy (families, IOC precision/recall) is NOT established.
- No licensed known-sample corpus is stored in the repo; expectations.json has no entries.
- for-loop recovery matched 0 loops and switch recovery 0 of 3 tables on this sample.

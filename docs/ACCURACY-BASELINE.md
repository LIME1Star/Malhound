# Accuracy baseline (0.2.0)

Measured with `run_baseline` machinery (`orchestrator/malhound/baseline.py`), static analysis only.

## What was measured

| Sample | Result |
|---|---|
| Unknown PE (sha256 eceb2f25...b414), ground truth unknown, no family claim | measured, below |
| PuTTY 64-bit (sha256 d01fdb5a...6c87), benign | NOT measured: run exceeded 110 s in the sandbox and was cut off. Performance of recursive disasm on a ~1 MB binary is an open issue. |

## Unknown PE (9.3 s)
- 43505 strings, 125 functions, 1667 blocks, 3 jump tables.
- IOC candidates (indicators, not proof): 1 IPv4, 3 BTC-like strings, 2 paths, 43 filenames, 7 domains.
- Pseudo-C structuring, strict (a `goto` is not structure):
  - thunks 15, excluded
  - fully structured 44 of 110 = **40%**
  - goto-only 40, partial 23, none 3
  - 561 branches lowered to explicit goto, 53 left as raw asm branches.
- The earlier "72 of 125 (57%)" counted `if (c) goto` as structured. It was inflated; 40% is the strict figure.

## Gaps
- Only one real sample with unknown ground truth. Detection accuracy (families, IOC precision/recall) is NOT established.
- No licensed known-sample corpus is stored in the repo; expectations.json has no entries.
- for-loop recovery matched 0 loops and switch recovery 0 of 3 tables on this sample.

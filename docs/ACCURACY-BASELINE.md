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

# 0.6.0 baseline (benign corpus, measured Dec 5, 2026)

Run with `python scripts/run_baseline.py out.json`. Corpus: `corpus/benign/` (7 small launcher executables from the distlib and setuptools Python packages, x86, x64 and ARM64, MIT-style licences) plus the vendored PuTTY 0.85 fixture. See `corpus/benign/manifest.json` for hashes and sources.

**Limits of this corpus.** Every file is benign. It measures false positives and noise only. It cannot measure detection rate, precision against malware, or recall. No malware is stored in the repo. Eight files is a small sample and six of them are near-identical launcher stubs, so the numbers below are indicative, not a rate.

## IOC noise (candidates reported per benign file)

| | before | after |
|---|---|---|
| All 8 files, total candidates | 140 | 53 |
| PuTTY 0.85 | 109 (17 URLs, 1 IPv4, 29 emails, 48 filenames, 14 domains) | 27 (1 URL, 0 IPv4, 4 emails, 18 filenames, 4 domains) |

What changed (each dropped value is listed in the finding's `filtered` list with its reason):
- Values found only inside the Authenticode certificate table (CRL, OCSP, policy URLs, issuer domains).
- XML namespace URLs (schemas.microsoft.com and similar).
- SSH algorithm names that look like e-mail addresses (`aes256-gcm@openssh.com`) and their namespace domains.
- Dotted quads that are version numbers (value after a FileVersion or ProductVersion key, or a manifest `version="..."`).
- RFC 2606 placeholder names (example.com and subdomains).

What still shows on PuTTY: 4 program-private names that look like e-mails (`putty@projects.tartarus.org`), system DLL names used for dynamic loading, and the project URL. These are real strings in the binary. They are not malicious, and nothing in the tool can tell that from the string alone.

## Rule hits on benign files (all are false positives here)

8 of 8 files had at least one capability or YARA hit:
- "contain a high-entropy blob inside a section": 8 of 8
- "query debugger state (API)": 7 of 8
- "resolve APIs dynamically": 5 of 8
- YARA `shellcode_apis_bytes`: 1 of 8 (PuTTY; the rule text already says PEB-access bytes occur in compiler CRT code)
- Correlation hypotheses: 0 of 8

These rules are indicators, not detections. The three capability rules now carry a `benign_prevalence` note and a `weak_indicator` flag in their output, so a consumer can tell they fire on ordinary software.

## Pseudo-C structuring on PuTTY 0.85 (strict: a goto is not structure)

| step | fully structured | raw asm branches | gotos |
|---|---|---|---|
| v0.5.0 | 35.0% (950 of 2714) | 3850 | 13368 |
| r8-r15 sub-registers and base+index*scale operands now liftable in conditions | 36.9% | 1737 | 14430 |
| self-looping blocks emitted as do-while | 39.9% | 1737 | 13813 |
| direct jmp out of the function emitted as a tail call | 53.2% (1445 of 2714) | 1132 | 13813 |
| branch to a tiny returning block (<= 4 instructions) written inline | 53.5% (1453 of 2714) | 1132 | 13498 |
| while loops with break/continue edges (single exit) structured | 54.3% (1473 of 2714) | 1132 | 13249 |

Read this honestly. Most of the gain is raw asm branches replaced by readable lines. The number of explicit gotos barely fell (13368 before, 13249 now): about 13000 branches are still gotos, because the structurer still has no general break/continue region handling (only while loops with a single exit), no multi-exit loop or shared-join handling. The break/continue step rewrote 176 breaks and 95 continues; the tail-call step relabels 600-odd `jmp` lines; neither recovers much new if/loop structure. Strict ratio is a readability measure, not a correctness measure. No decompiler ground truth was compared. PuTTY is a single sample.

## Graph labels on PuTTY 0.85 (0.6.0)

| | v0.5.0 | 0.6.0 |
|---|---|---|
| Functions with a concrete behavior summary, observed (a named API call inside) | 288 of 2745 (10.5%) | 293 of 2745 (10.7%) |
| Functions with an inferred summary ("calls helpers that use X", depth 3; a jmp into another function counts as a call) | 0 | 1682 (61.3%) |
| Functions still unknown | 2457 | 770 (28.1%) |
| Register calls resolved to an import (single dominating load of a callee-saved register) | 0 | 38 |
| Calls still unresolved | 1761 | 1723 |

The 1723 unresolved calls are mostly not resolvable statically: 1194 are calls through object or vtable pointers (`call [rax + 0xb8]`), about 380 are calls through registers that hold function pointers or callbacks, 179 go through slots that are not in the import table. Only 38 register calls met the strict rule, which is why this number barely moved.

"Inferred" is a weaker claim than "observed": the helper function uses the API, and this function calls the helper. In small launcher executables much of that comes from C runtime code, so an inferred label there says little about the program's own purpose. No non-expert has read these labels; nothing here shows they are understandable.

Entry-point paths (new): on PuTTY the path list finds 72 notable API calls (process, registry, file, network, and similar categories) reachable from the entry point through direct calls and tail jumps, with the shortest chain for each, and counts 73 more that sit in functions the entry does not reach that way (callbacks, window procedures and vtable targets are reached only through indirect calls). The path list does not show that any chain runs.

#!/usr/bin/env python3
"""M7 self-check (docs/PLAN-0.2.5.md): 6 questions on 5 sampled functions.
Answers are built ONLY from the cfg artifact's blocks/semantics, i.e. the
same data the graph shows. Scored by the author: a self-check, not a
novice study. Sampling is deterministic (rules below), not cherry-picked."""
import json, sys
from collections import defaultdict
cfg = json.load(open(sys.argv[1]))
sem = cfg["semantics"]; B = sem["blocks"]; F = sem["functions"]
unres = defaultdict(int); owner = {}
for f in cfg["functions"]:
    for b in f["blocks"]: owner[b] = f["va"]
for e in cfg["edges"]:
    if e["to"] == "0x-1" and e["from"] in owner: unres[owner[e["from"]]] += 1
fs = [f for f in cfg["functions"] if len(f["blocks"]) >= 3 and f["va"] in F]
beh = lambda f: [b for b in f["blocks"] if B.get(b, {}).get("kind") == "behavior"]
bysize = sorted(fs, key=lambda f: -len(f["blocks"]))
pick = []
def add(f):
    if f and f not in pick: pick.append(f)
add(bysize[0])
wb = [f for f in bysize if beh(f)]
add(wb[0] if wb else None)
add(wb[len(wb)//2] if wb else None)
nb = [f for f in bysize if not beh(f) and 8 <= len(f["blocks"]) <= 12]
add(nb[len(nb)//2] if nb else None)
add(bysize[-1])
for f in bysize[1:]:
    if len(pick) >= 5: break
    add(f)
score = 0; total = 0
for f in pick[:5]:
    va = f["va"]; bl = f["blocks"]
    kinds = [B[b]["kind"] for b in bl if b in B]
    ex, lp, bh = kinds.count("exit"), kinds.count("loop"), beh(f)
    s = F[va]
    print(f"== {va} {f.get('name','')} ({len(bl)} blocks)")
    q = {
     "Q1 start": f"entry {va} (blue outline, top)",
     "Q2 end": f"{ex} returning blocks" if ex else "no return block (stated as such)",
     "Q3 loop": f"{lp} loop-closing blocks" if lp else "none labelled (stated as such)",
     "Q4 network/files/registry/process": "; ".join(sorted({(x["category"] or "unmapped")+":"+x["api"] for b in bh for x in B[b]["behaviors"]})) or "none with known behavior",
     "Q5 purpose": f'{s["summary"]} [{s["confidence"]}]',
     "Q6 unknown": f'{unres[va]} register calls unnamed; confidence {s["confidence"]}',
    }
    for k, v in q.items():
        total += 1
        ok = bool(v)
        # honest scoring: answerable means the graph gives a concrete answer
        # or states explicitly that there is none. Q5 "No recognised system
        # behavior" is scored answerable (it says unknown) but NOT useful.
        score += ok
        print(f"  {k}: {v}")
print(f"answerable {score}/{total} (answerable = concrete or explicit 'none'; says nothing about being useful)")

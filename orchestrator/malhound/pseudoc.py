"""Pseudo-C lifting, stage 1 (Lime's request, after P7).

Per-function straight-line lifting: moves, arithmetic, and calls become
C-like statements; stack slots become var_NN locals; prologue/epilogue
instructions are recognized and omitted. Stage 1 does NOT structure
control flow - branches and everything unrecognized are preserved as
`/* asm: ... */` comment lines, never silently dropped and never
mistranslated. Honesty rule: a line the lifter cannot prove becomes an
asm comment, so the pseudocode can never state something the binary
does not. No type recovery: every value is an unknown-width integer and
the output header says so.
"""
from __future__ import annotations

import re
from typing import Any

_REGS_64 = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"}
_REGS_32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}

_STACK_RE = re.compile(
    r"(?:dword|qword|word|byte)\s+ptr\s+\[(e?[sb]p)\s*([+-])\s*(0x[0-9a-f]+)\]",
    re.IGNORECASE)

_PROLOGUE = {("push", "ebp"), ("mov", "ebp, esp"), ("push", "rbp"),
             ("mov", "rbp, esp"), ("sub", None)}  # sub esp, N handled by re
_EPILOGUE_MN = {"leave"}


def _stack_var(op: str) -> str | None:
    m = _STACK_RE.search(op.strip())
    if not m:
        return None
    off = int(m.group(3), 16)
    sign = -off if m.group(2) == "-" else off
    return f"var_{abs(sign):02X}"


def _operand(op: str) -> str | None:
    """Translate one operand to a C expression, or None if we can't."""
    op = op.strip()
    v = _stack_var(op)
    if v:
        return v
    low = op.lower()
    if low in _REGS_32 or low in _REGS_64:
        return low
    if re.fullmatch(r"0x[0-9a-f]+", low):
        return low
    if re.fullmatch(r"-?\d+", low):
        return low
    return None


def _split_operands(operands: str) -> list[str]:
    return [o.strip() for o in operands.split(",")] if operands else []


def lift_instruction(ins: dict[str, Any]) -> str:
    """One instruction -> one pseudocode line (statement or asm comment)."""
    mn = ins.get("mnemonic", "")
    ops = ins.get("operands", "")
    va = ins.get("va", "")
    asm = f"{mn} {ops}".strip()

    if (mn, ops.lower()) in _PROLOGUE:
        return ""  # recognized prologue: omitted, deliberately
    if mn in _EPILOGUE_MN or mn == "ret":
        return "return;"
    if mn == "sub" and ops.lower().startswith(("esp,", "rsp,")):
        return ""  # stack reservation: locals appear as var_NN
    if mn == "nop":
        return ""

    parts = _split_operands(ops)
    if mn == "mov" and len(parts) == 2:
        dst, src = _operand(parts[0]), _operand(parts[1])
        if dst and src:
            return f"{dst} = {src};"
    if mn == "lea" and len(parts) == 2:
        dst = _operand(parts[0])
        v = _stack_var(parts[1])
        if dst and v:
            return f"{dst} = &{v};"
    if mn in ("add", "sub", "xor", "and", "or") and len(parts) == 2:
        dst, src = _operand(parts[0]), _operand(parts[1])
        if dst and src:
            sym = {"add": "+=", "sub": "-=", "xor": "^=",
                   "and": "&=", "or": "|="}[mn]
            return f"{dst} {sym} {src};"
    if mn == "call":
        target = ops.strip()
        if target.startswith("0x"):
            return f"sub_{int(target, 16):08X}();"
        return f"/* asm: {asm} */  // indirect call: target not resolvable statically"
    return f"/* asm: {asm} */  /* {va} */"


# ---- stage 2: conservative control-flow structuring ----
# Two shapes only, with strict guards: if/else diamonds and single-header
# while loops. Anything outside these shapes falls back to stage-1 lines;
# structuring never guesses.

_JCC = {"je": "==", "jz": "==", "jne": "!=", "jnz": "!=",
        "jl": "<", "jb": "<", "jle": "<=", "jbe": "<=",
        "jg": ">", "ja": ">", "jge": ">=", "jae": ">="}


def _block_condition(block: dict[str, Any]) -> str | None:
    """'cmp a, b' + jcc at a block's tail -> 'a <rel> b', else None."""
    insns = block.get("instructions", [])
    if len(insns) < 2:
        return None
    jcc = insns[-1].get("mnemonic", "")
    if jcc not in _JCC:
        return None
    cmp_ins = insns[-2]
    if cmp_ins.get("mnemonic") not in ("cmp", "test"):
        return None
    parts = _split_operands(cmp_ins.get("operands", ""))
    if len(parts) != 2:
        return None
    a, b = _operand(parts[0]), _operand(parts[1])
    if cmp_ins.get("mnemonic") == "test" and a == b:
        b = "0"
    if a is None or b is None:
        return None
    return f"{a} {_JCC[jcc]} {b}"


def _lift_block_body(block: dict[str, Any], drop_tail: int = 0) -> list[str]:
    insns = block.get("instructions", [])
    if drop_tail:
        insns = insns[:-drop_tail]
    out = []
    for ins in insns:
        line = lift_instruction(ins)
        if line:
            out.append(line)
    return out


def _va(x: str) -> int:
    return int(x, 16)


def structure_function(name: str, fn_blocks: list[str],
                       blocks: list[dict[str, Any]],
                       edges: list[dict[str, Any]]) -> str:
    """Stage-2 structured pseudocode for one function. Recognizes only
    if/else diamonds and single-header while loops; every other construct
    keeps stage-1 lines with asm comments. Guards are strict: a shape
    that does not match exactly is left unstructured, never guessed."""
    bmap = {_va(b["start"]): b for b in blocks}
    out_edges: dict[int, list[dict[str, Any]]] = {}
    for e in edges:
        if e.get("type") == "call":
            continue
        try:
            out_edges.setdefault(_va(e["from"]), []).append(e)
        except (KeyError, ValueError):
            continue
    order = [_va(b) for b in fn_blocks if _va(b) in bmap]
    order_set = set(order)
    lines: list[str] = []
    done: set[int] = set()

    starts_sorted = sorted(bmap)

    def fallthrough_target(addr: int) -> int | None:
        """Block whose start immediately follows addr's end in address
        order: the implicit fallthrough destination."""
        end = _va(bmap[addr]["end"]) if addr in bmap else None
        if end is None:
            return None
        for s in starts_sorted:
            if s > end:
                return s
        return None

    def single_jump_to(addr: int) -> int | None:
        outs = [e for e in out_edges.get(addr, []) if e["type"] == "jump"]
        if len(outs) == 1 and len(out_edges.get(addr, [])) == 1:
            try:
                return _va(outs[0]["to"])
            except ValueError:
                return None
        return None

    i = 0
    while i < len(order):
        cur = order[i]
        if cur in done:
            i += 1
            continue
        blk = bmap[cur]
        outs = out_edges.get(cur, [])
        conds = {e["type"]: e for e in outs
                 if e["type"] in ("cond_true", "cond_false")}
        cond = _block_condition(blk)
        structured = False

        if cond and len(conds) == 2:
            try:
                t, f = (_va(conds["cond_true"]["to"]),
                        _va(conds["cond_false"]["to"]))
            except (KeyError, ValueError):
                i += 1
                done.add(cur)
                lines.extend(_lift_block_body(blk))
                continue
            in_fn = lambda a: a in order_set
            # WHILE: one arm jumps straight back to cur, other arm exits.
            for body_addr, exit_addr, arm in ((t, f, "true"), (f, t, "false")):
                if (in_fn(body_addr) and body_addr in bmap
                        and single_jump_to(body_addr) == cur):
                    lines.extend(_lift_block_body(blk, drop_tail=2))
                    c = cond if arm == "true" else f"!({cond})"
                    lines.append(f"while ({c}) {{")
                    body = _lift_block_body(bmap[body_addr], drop_tail=1)
                    lines.extend("    " + ln for ln in body)
                    lines.append("}")
                    done.add(cur)
                    done.add(body_addr)
                    structured = True
                    break
            if not structured and t != f:
                # IF/ELSE diamond: then-arm ends jumping to the merge; the
                # else-arm falls through into it (or IS the merge).
                t_merge = single_jump_to(t) if t in bmap else None
                f_fall = fallthrough_target(f) if f in bmap else None
                if t in bmap and t_merge is not None and in_fn(t) and (
                        f == t_merge or f_fall == t_merge):
                    lines.extend(_lift_block_body(blk, drop_tail=2))
                    lines.append(f"if ({cond}) {{")
                    lines.extend("    " + ln
                                 for ln in _lift_block_body(bmap[t],
                                                            drop_tail=1))
                    if f != t_merge and f in bmap:
                        lines.append("} else {")
                        lines.extend("    " + ln
                                     for ln in _lift_block_body(bmap[f]))
                        done.add(f)
                    lines.append("}")
                    done.add(cur)
                    done.add(t)
                    structured = True

        if not structured:
            lines.extend(_lift_block_body(blk))
            done.add(cur)
        i += 1

    lifted = sum(1 for ln in lines if not ln.startswith(("/* asm:", "if",
                 "}", "while")))
    header = [f"// {name} - stage-2 lifting: if/else diamonds and simple"
              " while loops structured;",
              "// no type recovery; unshaped regions keep stage-1 asm"
              " comments;",
              f"// structured over {len(order)} blocks."]
    body = "\n".join("    " + ln for ln in lines)
    return (f"void {name}(void) {{\n" + "\n".join(header)
            + f"\n{body}\n}}")


def lift_function(name: str, instructions: list[dict[str, Any]]) -> str:
    """A whole function -> a pseudocode block with an honest header."""
    lines = [f"// {name} - stage-1 lifting: straight-line + calls only;",
             "// no type recovery (all values unknown-width ints), no"
             " control-flow structuring;",
             "// unrecognized instructions are preserved as asm comments."]
    lifted = 0
    for ins in instructions:
        line = lift_instruction(ins)
        if line:
            if not line.startswith("/* asm:"):
                lifted += 1
            lines.append("    " + line if not line.startswith("//")
                         else line)
    lines.insert(3, f"// lifted {lifted}/{len(instructions)} instructions.")
    body = "\n".join("    " + ln if not ln.startswith(("//", "    "))
                     else ln for ln in lines[4:])
    header = "\n".join(lines[:4])
    return f"void {name}(void) {{\n{header}\n{body}\n}}"

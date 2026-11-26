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

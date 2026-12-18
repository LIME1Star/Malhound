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

import bisect
import re
from typing import Any

_REGS_64 = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"}
_REGS_32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
            # 16/8-bit registers: names only, no width tracking
            "ax", "bx", "cx", "dx", "si", "di", "al", "bl", "cl", "dl",
            "ah", "bh", "ch", "dh", "sil", "dil"}

# r8..r15 in their 32/16/8-bit forms plus spl/bpl. Without these an operand
# like `r15d` was "unliftable", and the clobber check could not see that
# `mov r8d, ...` rewrites what `cmp r8, ...` read (0.6.0).
_REGS_32 |= {f"r{n}{sfx}" for n in range(8, 16) for sfx in ("d", "w", "b")}
_REGS_32 |= {"spl", "bpl"}

_STACK_RE = re.compile(
    r"(?:dword|qword|word|byte)\s+ptr\s+\[([er]?[sb]p)\s*([+-])\s*"
    r"(0x[0-9a-f]+|\d+)\]",
    re.IGNORECASE)

# stack reference without a size prefix, as lea prints it: [rsp + 0x20]
_STACK_NOPFX = re.compile(
    r"^\[([er]?[sb]p)\s*([+-])\s*(0x[0-9a-f]+|\d+)\]$", re.IGNORECASE)

# rip-relative reference: [rip + 0x12b133], optionally with a size prefix
_RIP_MEM = re.compile(
    r"^(?:(?:dword|qword|word|byte)\s+ptr\s+)?\[rip\s*([+-])\s*"
    r"(0x[0-9a-f]+|\d+)\]$",
    re.IGNORECASE)

_SIZE_PREFIX = re.compile(r"^(?:dword|qword|word|byte)\s+ptr\s+",
                          re.IGNORECASE)
_MEM_ABS = re.compile(r"^\[(0x[0-9a-f]+|\d+)\]$", re.IGNORECASE)
_REG_NAME = r"(?:e[a-z]{2}|r(?:[a-z]{2}|1?[0-9]))"
_MEM_REG = re.compile(
    r"^\[(" + _REG_NAME + r")"
    r"(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]$", re.IGNORECASE)
# base + index*scale (+/- disp), e.g. [rsi + rbx*8 + 4]
_MEM_SIB = re.compile(
    r"^\[(" + _REG_NAME + r")\s*\+\s*(" + _REG_NAME + r")"
    r"(?:\s*\*\s*([1248]))?"
    r"(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]$", re.IGNORECASE)

_PROLOGUE = {("push", "ebp"), ("mov", "ebp, esp"), ("push", "rbp"),
             ("mov", "rbp, esp"), ("sub", None)}  # sub esp, N handled by re
_EPILOGUE_MN = {"leave"}


def _stack_var(op: str) -> str | None:
    m = _STACK_RE.search(op.strip())
    if not m:
        return None
    off_s = m.group(3).lower()
    off = int(off_s, 16) if off_s.startswith("0x") else int(off_s)
    sign = -off if m.group(2) == "-" else off
    base = m.group(1).lower()
    if base.endswith("bp"):
        # Frame-pointer based: below the frame pointer is a local, above it
        # is the saved frame/return address/arguments. Separate namespaces
        # so [ebp-0x10] and [ebp+0x10] cannot collide (MH-005).
        return f"var_{-sign:02X}" if sign < 0 else f"arg_{sign:02X}"
    # Stack-pointer based: offsets are slots above the current sp.
    return f"var_{sign:02X}" if sign >= 0 else f"var_m{-sign:02X}"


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
    if _SIZE_PREFIX.match(op):
        width = op.strip().split()[0].lower()  # dword/qword/word/byte
        mem = _SIZE_PREFIX.sub("", op).strip().lower()
        m = _MEM_ABS.fullmatch(mem)
        if m:
            addr = int(m.group(1), 0)
            return f"{width}_{addr:08X}"  # global; width from prefix only
        m = _MEM_REG.fullmatch(mem)
        if m:
            base, sign, off = m.group(1), m.group(2), m.group(3)
            if off is None:
                return f"*{base}"
            n = int(off, 0)
            arrow = "-" if sign == "-" else "+"
            return f"*({base} {arrow} {n})"
        m = _MEM_SIB.fullmatch(mem)
        if m:
            base, idx, scale, sign, off = m.groups()
            if (base in _REGS_32 | _REGS_64 or base.startswith("r")
                    ) and idx != "rip":
                addr = f"{base} + {idx}" + (f" * {scale}" if scale else "")
                if off is not None:
                    addr += f" {'-' if sign == '-' else '+'} {int(off, 0)}"
                return f"*({addr})"
    return None


def _split_operands(operands: str) -> list[str]:
    return [o.strip() for o in operands.split(",")] if operands else []


def _rip_target(ins: dict[str, Any], op: str) -> int | None:
    """Absolute address of a rip-relative operand, from the instruction's
    own VA and byte length (disp is relative to the next instruction).
    None when the VA or bytes are missing."""
    m = _RIP_MEM.match(op.strip())
    if not m:
        return None
    va_s, bhex = ins.get("va", ""), ins.get("bytes", "")
    if not va_s or not bhex:
        return None
    try:
        disp = int(m.group(2), 0)
        if m.group(1) == "-":
            disp = -disp
        return int(va_s, 16) + len(bhex) // 2 + disp
    except ValueError:
        return None


def _lea_expr(op: str) -> str | None:
    """Address arithmetic of a plain [base + index*scale +/- disp] lea
    source, without a size prefix, as a C expression (no deref)."""
    s = op.strip().lower()
    m = _MEM_SIB.fullmatch(s)
    if m:
        base, idx, scale, sign, off = m.groups()
        if idx != "rip":
            e = f"{base} + {idx}" + (f" * {scale}" if scale else "")
            if off is not None:
                e += f" {'-' if sign == '-' else '+'} {int(off, 0)}"
            return e
    m = _MEM_REG.fullmatch(s)
    if m and m.group(1) != "rip":
        base, sign, off = m.group(1), m.group(2), m.group(3)
        if off is None:
            return base
        return f"{base} {'-' if sign == '-' else '+'} {int(off, 0)}"
    return None


def lift_instruction(ins: dict[str, Any],
                     imports: dict[int, tuple[str, str]] | None = None
                     ) -> str:
    """One instruction -> one pseudocode line (statement or asm comment).
    imports maps IAT slot VAs to (dll, name) so a call through the import
    table names the imported function."""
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
        if dst:
            v = _stack_var(parts[1])
            if v:
                return f"{dst} = &{v};"
            m = _STACK_NOPFX.match(parts[1].strip())
            if m:
                off = int(m.group(3), 0)
                if m.group(2) == "-":
                    off = -off
                base = m.group(1).lower()
                if base.endswith("bp"):
                    v = f"var_{-off:02X}" if off < 0 else f"arg_{off:02X}"
                else:
                    v = (f"var_{off:02X}" if off >= 0
                         else f"var_m{-off:02X}")
                return f"{dst} = &{v};"
            ea = _rip_target(ins, parts[1])
            if ea is not None:
                return f"{dst} = &g_{ea:08X};  /* rip-relative lea */"
            src = _lea_expr(parts[1])
            if src:
                return f"{dst} = {src};"
    if mn in ("add", "sub", "xor", "and", "or") and len(parts) == 2:
        dst, src = _operand(parts[0]), _operand(parts[1])
        if dst and src:
            sym = {"add": "+=", "sub": "-=", "xor": "^=",
                   "and": "&=", "or": "|="}[mn]
            return f"{dst} {sym} {src};"
    if mn in ("inc", "dec") and len(parts) == 1:
        dst = _operand(parts[0])
        if dst:
            return f"{dst} {'+=' if mn == 'inc' else '-='} 1;"
    if mn == "call":
        target = ops.strip()
        if target.startswith("0x"):
            return f"sub_{int(target, 16):08X}();"
        # A call the disassembler attributed from validated metadata (PLT
        # stub from the relocation table, or a GOT slot that matches a named
        # relocation). Same evidence as the listing, so the two views agree.
        attributed = ins.get("callee") if isinstance(ins, dict) else None
        if attributed:
            source = (ins.get("callee_source") or "import")
            bare = attributed[:-4] if attributed.endswith("@plt") else \
                attributed
            how = {"plt": "PLT stub", "got": "GOT slot, named "
                   "relocation"}.get(source, "import")
            return f"{bare}();  /* imported: {how} */"
        ea = _rip_target(ins, target)
        if ea is not None and imports and ea in imports:
            dll, name = imports[ea]
            return f"{name}();  /* {dll} */"
        return f"/* asm: {asm} */  // indirect call: target not resolvable statically"
    return f"/* asm: {asm} */  /* {va} */"


# ---- stage 2: conservative control-flow structuring ----
# Two shapes only, with strict guards: if/else diamonds and single-header
# while loops. Anything outside these shapes falls back to stage-1 lines;
# structuring never guesses.

_JCC = {"je": "==", "jz": "==", "jne": "!=", "jnz": "!=",
        "jl": "<", "jb": "<", "jle": "<=", "jbe": "<=",
        "jg": ">", "ja": ">", "jge": ">=", "jae": ">="}

# jl/jle/jg/jge compare signed (SF vs OF); jb/jbe/ja/jae compare unsigned
# (CF). Both rendered as `<` before, so the reader could not tell which the
# branch used (decision report F7). The signed form stays plain - it is what
# C means by `<` on an int - and the unsigned form is marked.
_UNSIGNED_REL = {"jb", "jbe", "ja", "jae"}
_UNSIGNED_MARK = " /* unsigned */"


def _rel_mark(jcc: str) -> str:
    """Marker for a comparison whose signedness the branch fixes."""
    return _UNSIGNED_MARK if jcc in _UNSIGNED_REL else ""


_FLAG_SAFE = {"push", "pop", "mov", "lea", "nop"}  # never touch EFLAGS


_FAMILY = {}
for _fam, _names in {
        "a": "rax eax ax al ah", "b": "rbx ebx bx bl bh",
        "c": "rcx ecx cx cl ch", "d": "rdx edx dx dl dh",
        "si": "rsi esi si sil", "di": "rdi edi di dil",
        "bp": "rbp ebp bp bpl", "sp": "rsp esp sp spl",
        **{f"r{n}": f"r{n} r{n}d r{n}w r{n}b" for n in range(8, 16)}
        }.items():
    for _n in _names.split():
        _FAMILY[_n] = _fam


def _regs_in(text: str) -> set[str]:
    return {_FAMILY[t] for t in re.findall(r"[a-z0-9]+", text.lower())
            if t in _FAMILY}


def _clobbers_between(flag_ins: dict[str, Any],
                      between: list[dict[str, Any]]) -> bool:
    """True when a flag-preserving instruction between the flag setter and
    the jcc writes a register (or memory) the flag setter read. The
    condition is rendered after those instructions, so it would name the
    rewritten value."""
    ops = flag_ins.get("operands", "")
    read_regs = _regs_in(ops)
    reads_mem = "[" in ops
    for i in between:
        mn = i.get("mnemonic")
        if mn not in ("mov", "pop", "lea"):
            continue
        parts = _split_operands(i.get("operands", ""))
        if not parts:
            continue
        dst = parts[0]
        if "[" in dst:
            if reads_mem:
                return True
        elif _regs_in(dst) & read_regs:
            return True
    return False


_ID = r"[A-Za-z_][A-Za-z0-9_]*"


def _forify(lines: list[str]) -> list[str]:
    """Rewrite `V = init; while (C) { ...; V += k; }` as a for loop.
    Text-level and strict: the init is the line right before the while,
    the step is the last statement of the body, V occurs in C, and no
    label sits inside the body (a goto into the body would bypass the
    init). Pseudo-C has no continue, so the rewrite never changes flow."""
    out = list(lines)
    i = 1
    while i < len(out):
        m = re.match(rf"^(\s*)while \((.*)\) \{{$", out[i])
        init = re.match(rf"^\s*({_ID}) = (.+);$", out[i - 1])
        if not (m and init):
            i += 1
            continue
        pad, cond = m.group(1), m.group(2)
        var = init.group(1)
        end = None
        for j in range(i + 1, len(out)):
            if out[j] == pad + "}":
                end = j
                break
            if not out[j].startswith(pad + "    "):
                break
        if end is None or end - i < 2:
            i += 1
            continue
        step = re.match(rf"^\s*{re.escape(var)} ([+-]=) (.+);$", out[end - 1])
        body = out[i + 1:end - 1]
        # `continue` blocks the rewrite: in a while loop it skips the
        # tail step, in a for loop it runs it - the flow would change.
        if (step and re.search(rf"\b{re.escape(var)}\b", cond)
                and not any("continue" in b for b in body)
                and not any(re.match(r"^\s*loc_[0-9A-F]{8}:$", b)
                            for b in body)
                and not any(re.search(rf"\b{re.escape(var)}\b", b)
                            and re.match(r"^\s*(break|goto)", b.strip())
                            for b in body)):
            head = (f"{pad}for ({var} = {init.group(2)}; {cond}; "
                    f"{var} {step.group(1)} {step.group(2)}) {{")
            out[i - 1:end + 1] = [head] + body + [pad + "}"]
            continue
        i += 1
    return out


_NOT_FLIP = {"==": "!=", "!=": "==", "<": ">=", ">=": "<",
             ">": "<=", "<=": ">"}
_NOT_REL = re.compile(r"^(.+?)\s*(==|!=|<=|>=|<|>)\s*(.+)$")


_PUSH_RE = re.compile(r"^(\s*)/\* asm: push (\w+) \*/")
_POP_RE = re.compile(r"^(\s*)/\* asm: pop (\w+) \*/")
_CANARY_LOAD = re.compile(
    r"^(\s*)(\w+) = \*\(rip \+ (\d+)\);$")
_CANARY_XOR = re.compile(r"^(\s*)(\w+) \^= (?:r|e)sp;$")
_CANARY_STORE = re.compile(r"^(\s*)var_(\w+) = (\w+);$")
_CANARY_LOADV = re.compile(r"^(\s*)(\w+) = var_(\w+);$")
_CANARY_CALL = re.compile(r"^(\s*)(sub_[0-9A-F]+\(\);)$")


def _prettify(lines: list[str]) -> list[str]:
    """Text-level cleanup of finished pseudo-C lines. Two rewrites, both
    conservative: a run of >= 2 pushes at the very top of the body (or
    pops right before a return) becomes one summary comment, and the
    stack-canary store/check triples collapse to annotated comments.
    Nothing is dropped: the comment names every register involved."""
    out = list(lines)
    # prologue push run at body start
    run = 0
    while run < len(out) and _PUSH_RE.match(out[run]):
        run += 1
    if run >= 2:
        regs = [_PUSH_RE.match(out[k]).group(2) for k in range(run)]
        pad = _PUSH_RE.match(out[0]).group(1)
        out[:run] = [f"{pad}/* prologue saves: {', '.join(regs)} */"]
    # pop runs immediately before a return;
    i = 0
    while i < len(out):
        if out[i].strip() == "return;":
            j = i - 1
            while j >= 0 and _POP_RE.match(out[j]):
                j -= 1
            if i - 1 - j >= 2:
                regs = [_POP_RE.match(out[k]).group(2)
                        for k in range(j + 1, i)]
                pad = _POP_RE.match(out[j + 1]).group(1)
                out[j + 1:i] = [
                    f"{pad}/* epilogue restores: {', '.join(regs)} */"]
                i = j + 2
                continue
        i += 1
    # stack canary: reg = *(rip + N); reg ^= rsp; var_XX = reg;
    canary_var = None
    i = 0
    while i + 2 < len(out):
        m1 = _CANARY_LOAD.match(out[i])
        m2 = _CANARY_XOR.match(out[i + 1]) if m1 else None
        m3 = _CANARY_STORE.match(out[i + 2]) if m2 else None
        if m1 and m2 and m3 and m1.group(2) == m2.group(2) == m3.group(3):
            canary_var = f"var_{m3.group(2)}"
            pad = m1.group(1)
            out[i:i + 3] = [
                f"{pad}/* stack canary: {canary_var} = "
                f"*(rip + {m1.group(3)}) ^ rsp */"]
            break
        i += 1
    # epilogue check: reg = var_XX; reg ^= rsp; sub_YYYY();
    if canary_var:
        i = 0
        while i + 2 < len(out):
            m1 = _CANARY_LOADV.match(out[i])
            m2 = _CANARY_XOR.match(out[i + 1]) if m1 else None
            m3 = _CANARY_CALL.match(out[i + 2]) if m2 else None
            if (m1 and m2 and m3
                    and f"var_{m1.group(3)}" == canary_var
                    and m1.group(2) == m2.group(2)):
                pad = m1.group(1)
                out[i:i + 3] = [
                    f"{pad}{m3.group(2)}"
                    f"  /* stack canary check ({canary_var}) */"]
                continue
            i += 1
    return out


def _not(c: str) -> str:
    """Logical negation without stacking '!(!(' pairs. A plain relational
    condition is negated by flipping its operator: !(a == b) is a != b.
    Compound (&& / ||) conditions keep the explicit !(...) form."""
    if c.startswith("!(") and c.endswith(")"):
        inner, depth = c[2:-1], 0
        ok = True
        for ch in inner:
            depth += (ch == "(") - (ch == ")")
            if depth < 0:
                ok = False
                break
        if ok and depth == 0:
            return inner
    if "&&" not in c and "||" not in c:
        m = _NOT_REL.match(c)
        if m:
            a, op, b = m.groups()
            # No parens on either side: otherwise the operator found may
            # sit inside a nested expression, not at the top level.
            if not any(p in a or p in b for p in "()"):
                return f"{a} {_NOT_FLIP[op]} {b}"
    return f"!({c})"


def _cond_split(block: dict[str, Any]) -> tuple[str, int] | None:
    """(condition, index of the cmp/test) for a block ending in cmp/test
    + jcc, allowing only flag-preserving instructions in between."""
    insns = block.get("instructions", [])
    if len(insns) < 2:
        return None
    jcc = insns[-1].get("mnemonic", "")
    if jcc not in _JCC:
        return None
    idx = len(insns) - 2
    while idx >= 0 and insns[idx].get("mnemonic") in _FLAG_SAFE:
        idx -= 1
    if idx < 0 or insns[idx].get("mnemonic") not in (
            "cmp", "test", "inc", "dec", "add", "sub", "and", "or", "xor"):
        return None
    flag_ins = insns[idx]
    if _clobbers_between(flag_ins, insns[idx + 1:-1]):
        return None  # a later mov/pop/lea rewrites what the condition reads
    mn = flag_ins.get("mnemonic")
    parts = _split_operands(flag_ins.get("operands", ""))
    if mn in ("cmp", "test"):
        if len(parts) != 2:
            return None
        a, b = _operand(parts[0]), _operand(parts[1])
        if a is None or b is None:
            return None
        if mn == "cmp":
            return f"{a} {_JCC[jcc]} {b}{_rel_mark(jcc)}", idx
        # test a, b sets flags from a & b with CF=OF=0.
        if parts[0].strip().lower() == parts[1].strip().lower():
            # test a, a: result is a itself
            rel = {"je": "==", "jz": "==", "jne": "!=", "jnz": "!=",
                   "jl": "<", "jle": "<=", "jg": ">", "jge": ">="}.get(jcc)
            if rel is not None:
                return f"{a} {rel} 0", idx
            if jcc == "ja":   # CF=0 and ZF=0
                return f"{a} != 0", idx
            if jcc == "jbe":  # CF=1 or ZF=1, CF is 0
                return f"{a} == 0", idx
            return None  # jb/jae after test: constant outcome, not lifted
        if jcc in ("je", "jz"):
            return f"({a} & {b}) == 0", idx
        if jcc in ("jne", "jnz"):
            return f"({a} & {b}) != 0", idx
        return None
    # ALU result flags: ZF reflects the result, so je/jne test the result
    # against 0. The instruction itself stays in the block body (index -1:
    # nothing is dropped). Carry-dependent jumps are not lifted: inc/dec
    # leave CF alone and add/sub/and/or/xor set it from the operation.
    if mn in ("inc", "dec", "add", "sub", "and", "or", "xor"):
        if jcc not in ("je", "jz", "jne", "jnz"):
            return None
        if mn in ("inc", "dec"):
            if len(parts) != 1:
                return None
            dst = _operand(parts[0])
        else:
            if len(parts) != 2 or _operand(parts[1]) is None:
                return None
            dst = _operand(parts[0])
        if dst is None:
            return None
        return f"{dst} {_JCC[jcc]} 0", -1
    return None


def _block_condition(block: dict[str, Any]) -> str | None:
    """'cmp a, b' + jcc at a block's tail -> 'a <rel> b', else None.
    Flag-preserving instructions (push/pop/mov/lea) may sit between."""
    r = _cond_split(block)
    return r[0] if r else None


# setcc -> the jcc that tests the same flag combination
_SETCC = {"sete": "je", "setz": "jz", "setne": "jne", "setnz": "jnz",
          "setl": "jl", "setle": "jle", "setg": "jg", "setge": "jge",
          "setb": "jb", "setbe": "jbe", "seta": "ja", "setae": "jae"}


def _flag_condition(flag_ins: dict[str, Any], jcc: str) -> str | None:
    """Condition string for a flag setter + a jcc-style relation.
    Same rules as the block-tail path in _cond_split."""
    mn = flag_ins.get("mnemonic")
    parts = _split_operands(flag_ins.get("operands", ""))
    if mn in ("cmp", "test"):
        if len(parts) != 2:
            return None
        a, b = _operand(parts[0]), _operand(parts[1])
        if a is None or b is None:
            return None
        if mn == "cmp":
            return f"{a} {_JCC[jcc]} {b}{_rel_mark(jcc)}"
        if parts[0].strip().lower() == parts[1].strip().lower():
            rel = {"je": "==", "jz": "==", "jne": "!=", "jnz": "!=",
                   "jl": "<", "jle": "<=", "jg": ">", "jge": ">="}.get(jcc)
            if rel is not None:
                return f"{a} {rel} 0"
            if jcc == "ja":
                return f"{a} != 0"
            if jcc == "jbe":
                return f"{a} == 0"
            return None
        if jcc in ("je", "jz"):
            return f"({a} & {b}) == 0"
        if jcc in ("jne", "jnz"):
            return f"({a} & {b}) != 0"
        return None
    if mn in ("inc", "dec", "add", "sub", "and", "or", "xor"):
        if jcc not in ("je", "jz", "jne", "jnz"):
            return None
        if mn in ("inc", "dec"):
            if len(parts) != 1:
                return None
            dst = _operand(parts[0])
        else:
            if len(parts) != 2 or _operand(parts[1]) is None:
                return None
            dst = _operand(parts[0])
        if dst is None:
            return None
        return f"{dst} {_JCC[jcc]} 0"
    return None


def _setcc_line(insns: list[dict[str, Any]], idx: int) -> str | None:
    """`setcc dst` at insns[idx] -> `dst = (<cond>) ? 1 : 0;`, using the
    nearest preceding flag setter with only flag-preserving instructions
    in between (and none that rewrite what the condition reads)."""
    mn = insns[idx].get("mnemonic", "")
    jcc = _SETCC.get(mn)
    if jcc is None:
        return None
    parts = _split_operands(insns[idx].get("operands", ""))
    if len(parts) != 1:
        return None
    dst = _operand(parts[0])
    if dst is None:
        return None
    i = idx - 1
    while i >= 0 and insns[i].get("mnemonic") in _FLAG_SAFE:
        i -= 1
    if i < 0:
        return None
    flag_ins = insns[i]
    if flag_ins.get("mnemonic") not in (
            "cmp", "test", "inc", "dec", "add", "sub", "and", "or", "xor"):
        return None
    if _clobbers_between(flag_ins, insns[i + 1:idx]):
        return None
    cond = _flag_condition(flag_ins, jcc)
    if cond is None:
        return None
    return f"{dst} = ({cond}) ? 1 : 0;"


def _lift_seq(insns: list[dict[str, Any]],
              imports: dict[int, tuple[str, str]] | None = None
              ) -> list[str]:
    """Lift an instruction sequence; setcc uses the flag setter that
    precedes it in the same sequence."""
    out = []
    for k, ins in enumerate(insns):
        line = None
        if ins.get("mnemonic", "") in _SETCC:
            line = _setcc_line(insns, k)
        if line is None:
            line = lift_instruction(ins, imports)
        if line:
            out.append(line)
    return out


def _head_body(block: dict[str, Any],
               imports: dict[int, tuple[str, str]] | None = None
               ) -> list[str]:
    """Lift a conditional head's instructions except its cmp/test + jcc."""
    r = _cond_split(block)
    insns = block.get("instructions", [])
    keep = [i for k, i in enumerate(insns[:-1]) if r is None or k != r[1]]
    if r is not None and any(
            ins.get("mnemonic", "") in _SETCC
            and _setcc_line(insns, k) is not None
            for k, ins in enumerate(insns[:-1])
            if k > r[1]):
        # a setcc after the consumed cmp/test reads the same flags:
        # keep the flag setter visible as an asm comment
        keep = list(insns[:-1])
    return _lift_seq(keep, imports)


def _lift_block_body(block: dict[str, Any], drop_tail: int = 0,
                     imports: dict[int, tuple[str, str]] | None = None
                     ) -> list[str]:
    insns = block.get("instructions", [])
    if drop_tail:
        insns = insns[:-drop_tail]
    return _lift_seq(insns, imports)


def _va(x: str) -> int:
    return int(x, 16)


_IDX_CACHE: dict[str, Any] = {}


def _cfg_index(blocks: list[dict[str, Any]], edges: list[dict[str, Any]]):
    """Per-CFG lookup tables (block map, non-call out-edges, sorted block
    starts). Built once per (blocks, edges) pair so structuring many
    functions of one big CFG is not quadratic. The cache holds the lists
    themselves, so an id can't be reused while cached."""
    c = _IDX_CACHE
    if (c.get("blocks") is blocks and c.get("edges") is edges
            and c.get("nb") == len(blocks) and c.get("ne") == len(edges)):
        return c["bmap"], c["out"], c["starts"]
    bmap = {_va(b["start"]): b for b in blocks}
    out: dict[int, list[dict[str, Any]]] = {}
    for e in edges:
        if e.get("type") == "call":
            continue
        try:
            out.setdefault(_va(e["from"]), []).append(e)
        except (KeyError, ValueError):
            continue
    c.clear()
    c.update(blocks=blocks, edges=edges, nb=len(blocks), ne=len(edges),
             bmap=bmap, out=out, starts=sorted(bmap))
    return bmap, out, c["starts"]


def structure_function(name: str, fn_blocks: list[str],
                       blocks: list[dict[str, Any]],
                       edges: list[dict[str, Any]],
                       jump_tables: list[dict[str, Any]] | None = None,
                       imports: dict[int, tuple[str, str]] | None = None,
                       _diag: dict[str, int] | None = None
                       ) -> str:
    """Stage-2 structured pseudocode for one function. Region
    structuring over the function's CFG: if/else diamonds (nested and
    multi-block arms), early-return guards, and single-header while
    loops are recognized via post-dominator analysis; every other
    construct keeps stage-1 lines with asm comments. Guards are
    strict: arms must be single-entry regions with no unresolved
    indirect exits, a shape that does not match exactly is left
    unstructured, never guessed."""
    bmap, out_edges, starts_sorted = _cfg_index(blocks, edges)
    _mod_head_body = globals()["_head_body"]
    _mod_block_body = globals()["_lift_block_body"]

    def _head_body(blk):  # shadow module helpers with imports bound
        return _mod_head_body(blk, imports)

    def _lift_block_body(blk, drop_tail=0):
        return _mod_block_body(blk, drop_tail, imports)
    order = [_va(b) for b in fn_blocks if _va(b) in bmap]
    order_set = set(order)
    fn_block_set = set(order)
    done: set[int] = set()

    def fallthrough_target(addr: int) -> int | None:
        """Block whose start immediately follows addr's end in address
        order: the implicit fallthrough destination."""
        end = _va(bmap[addr]["end"]) if addr in bmap else None
        if end is None:
            return None
        i = bisect.bisect_right(starts_sorted, end)
        return starts_sorted[i] if i < len(starts_sorted) else None

    def succs(addr: int) -> list[int]:
        """In-function control-flow successors: branch targets, plus
        the implicit fallthrough for blocks that end without one."""
        blk = bmap.get(addr)
        if blk is None:
            return []
        ins = blk.get("instructions", [])
        last = ins[-1].get("mnemonic", "") if ins else ""
        res: list[int] = []
        for e in out_edges.get(addr, []):
            if e["type"] not in ("jump", "cond_true", "cond_false",
                                 "indirect"):
                continue
            try:
                v = _va(e["to"])
            except ValueError:
                continue
            if v in order_set and v not in res:
                res.append(v)
        if last in _JCC:
            ft = fallthrough_target(addr)
            if ft in order_set and ft not in res:
                res.append(ft)
            return res
        if last == "jmp" or last.startswith("ret"):
            return res
        if not res:
            ft = fallthrough_target(addr)
            if ft in order_set:
                res.append(ft)
        return res

    succ_map = {a: succs(a) for a in order_set}

    # ---- short-circuit conditions (&& / ||) ----
    # A conditional head whose one arm is a *pure* condition block (only a
    # lifted cmp/test + jcc, nothing else, reached from this head alone)
    # that shares the head's other target is one compound condition. The
    # pure block is contracted into the head so the usual region matching
    # sees one condition. If the head is not structured, the absorbed
    # blocks are still emitted as stage-1 lines (nothing is hidden).
    cond_tbl: dict[int, tuple[str, int, int]] = {}
    for a in sorted(order_set):
        r0 = _cond_split(bmap[a])
        cs = {e["type"]: e for e in out_edges.get(a, [])
              if e["type"] in ("cond_true", "cond_false")}
        if r0 and len(cs) == 2:
            try:
                t0 = _va(cs["cond_true"]["to"])
                f0 = _va(cs["cond_false"]["to"])
            except (KeyError, ValueError):
                continue
            if t0 in order_set and f0 in order_set and t0 != f0:
                cond_tbl[a] = (r0[0], t0, f0)
    preds0: dict[int, set[int]] = {}
    for a, ss in succ_map.items():
        for t in ss:
            preds0.setdefault(t, set()).add(a)
    absorbed_by: dict[int, list[int]] = {}
    entry_addr = order[0] if order else None

    def pure_cond(n: int, head: int) -> bool:
        return (n in cond_tbl and n != head and n != entry_addr
                and preds0.get(n, set()) == {head}
                and not _head_body(bmap[n])
                and not any(e["type"] == "indirect"
                            for e in out_edges.get(n, [])))

    merging = True
    while merging:
        merging = False
        for a in sorted(cond_tbl):
            if a not in order_set:
                continue
            c1, t, f = cond_tbl[a]
            new = None
            for side in (t, f):
                if not pure_cond(side, a):
                    continue
                c2, nt, nf = cond_tbl[side]
                if side == t:
                    if nf == f and nt != side:
                        new = (f"({c1}) && ({c2})", nt, f)
                    elif nt == f and nf != side:
                        new = (f"({c1}) && ({_not(c2)})", nf, f)
                else:
                    if nt == t and nf != side:
                        new = (f"({c1}) || ({c2})", t, nf)
                    elif nf == t and nt != side:
                        new = (f"({c1}) || ({_not(c2)})", t, nt)
                if new:
                    n = side
                    cond_tbl[a] = new
                    absorbed_by.setdefault(a, []).append(n)
                    absorbed_by.setdefault(a, []).extend(
                        absorbed_by.pop(n, []))
                    order_set.discard(n)
                    cond_tbl.pop(n, None)
                    succ_map.pop(n, None)
                    succ_map[a] = [new[1], new[2]]
                    preds0.pop(n, None)
                    for x in (new[1], new[2]):
                        ps = preds0.setdefault(x, set())
                        ps.discard(n)
                        ps.add(a)
                    merging = True
                    break
            if merging:
                break

    rev: dict[int, list[int]] = {}
    for a, ss in succ_map.items():
        for t in ss:
            rev.setdefault(t, []).append(a)

    def has_indirect(addr: int) -> bool:
        return any(e["type"] == "indirect" for e in out_edges.get(addr, []))

    EXIT = None  # virtual exit node for post-dominator analysis
    pdom: dict = {a: set(order_set) | {EXIT} for a in order_set}
    pdom[EXIT] = {EXIT}
    changed = True
    while changed:
        changed = False
        for a in order_set:
            ss = succ_map[a] or [EXIT]
            inter = None
            for t in ss:
                inter = pdom[t] if inter is None else inter & pdom[t]
            new = {a} | inter
            if new != pdom[a]:
                pdom[a] = new
                changed = True

    def ipdom(a: int) -> int | None:
        """Immediate post-dominator: the proper post-dominator closest
        to a (proper post-dominators of a node form a chain)."""
        proper = [p for p in pdom[a] if p != a and p is not EXIT]
        if not proper:
            return None
        return max(proper, key=lambda p: len(pdom[p]))

    def fwd(start: int, blockers: frozenset = frozenset()) -> set[int]:
        seen: set[int] = set()
        stack = [start]
        while stack:
            x = stack.pop()
            if x in seen or x in blockers or x not in order_set:
                continue
            seen.add(x)
            stack.extend(succ_map[x])
        return seen

    def bwd(start: int) -> set[int]:
        seen: set[int] = set()
        stack = [start]
        while stack:
            x = stack.pop()
            if x in seen or x not in order_set:
                continue
            seen.add(x)
            stack.extend(rev.get(x, []))
        return seen

    def single_entry(region: set[int], entry_src: int) -> bool:
        """Every in-region predecessor of a region block is inside the
        region, except edges from the structuring head itself."""
        for b in region:
            for p in rev.get(b, []):
                if p not in region and p != entry_src:
                    return False
        return True

    gotos: set[int] = set()

    def small_ret_body(t: int) -> list[str] | None:
        """Lines of a tiny returning block (<= 4 instructions, ends in
        ret, no indirect edge). A branch to it is written as the block's
        own lines plus `return;` instead of a goto: the same epilogue is
        shown at the branch, nothing is invented."""
        blk = bmap.get(t)
        if blk is None or t not in fn_block_set or has_indirect(t):
            return None
        insns = blk.get("instructions", [])
        if not insns or len(insns) > 4 or not insns[-1].get(
                "mnemonic", "").startswith("ret"):
            return None
        if t in tables_by_va:
            return None
        return _lift_block_body(blk)

    def lift_in_region(addr: int, drop_ok: frozenset,
                       loop_ctx: tuple[int, int] | None = None
                       ) -> list[str]:
        """Stage-1 lines for one block. A final unconditional jmp whose
        only target is the region's own exit (the merge or the loop
        header) is dropped - structured flow carries it. Any other jmp
        stays as an asm comment so no edge is ever hidden.

        loop_ctx is (header, exit) of the innermost enclosing structured
        while loop: a branch to the exit is a break, a branch to the
        header a continue. Rewritten only when the other arm is the
        implicit fallthrough, so no edge is ever hidden."""
        lh = lx = None
        if loop_ctx is not None:
            lh, lx = loop_ctx
        blk = bmap[addr]
        ins = blk.get("instructions", [])
        ss = succ_map.get(addr, [])
        ci = cond_tbl.get(addr)
        if ci:
            # unstructured conditional head: the branch is expressed as a
            # goto on the lifted condition, never silently dropped. The
            # false arm is the next line only when it is the block that
            # follows in address order and nothing was contracted into
            # this head; otherwise it gets an explicit goto.
            cond, t, f = ci
            out = list(_head_body(blk))
            ft = fallthrough_target(addr)
            if loop_ctx is not None and addr not in absorbed_by:
                if t == lx and f == ft:
                    out.append(f"if ({cond}) break;")
                    out.extend(table_comments(addr))
                    return out
                if f == lx and t == ft:
                    out.append(f"if ({_not(cond)}) break;")
                    out.extend(table_comments(addr))
                    return out
                if t == lh and f == ft:
                    out.append(f"if ({cond}) continue;")
                    out.extend(table_comments(addr))
                    return out
                if f == lh and t == ft:
                    out.append(f"if ({_not(cond)}) continue;")
                    out.extend(table_comments(addr))
                    return out
            rb = small_ret_body(t)
            if rb is not None:
                out.append(f"if ({cond}) {{")
                out.extend("    " + l for l in rb)
                out.append("}")
            else:
                gotos.add(t)
                out.append(f"if ({cond}) goto loc_{t:08X};")
            if addr in absorbed_by or f != fallthrough_target(addr):
                rb = small_ret_body(f)
                if rb is not None:
                    out.extend(rb)
                else:
                    gotos.add(f)
                    out.append(f"goto loc_{f:08X};")
            out.extend(table_comments(addr))
            return out
        tail_goto = None
        if (ins and ins[-1].get("mnemonic") == "jmp" and len(ss) == 1
                and ss[0] in drop_ok):
            ins = ins[:-1]
        elif (ins and ins[-1].get("mnemonic") == "jmp" and len(ss) == 1
              and ins[-1].get("operands", "").strip().startswith("0x")
              and ss[0] in order_set):
            ins = ins[:-1]
            tail_goto = ss[0]
        out = list(_lift_seq(ins, imports))
        out.extend(table_comments(addr))
        if tail_goto is not None:
            if loop_ctx is not None and tail_goto == lx:
                out.append("break;")
            elif loop_ctx is not None and tail_goto == lh:
                out.append("continue;")
            else:
                rb = small_ret_body(tail_goto)
                if rb is not None:
                    out.extend(rb)
                else:
                    gotos.add(tail_goto)
                    out.append(f"goto loc_{tail_goto:08X};")
        return out

    def terminal_arm(start: int, head: int) -> set[int] | None:
        """Region hanging off one arm that never rejoins the function:
        all its blocks' successors stay inside it and at least one ends
        in ret. Used for early-return guards."""
        region = fwd(start)
        if not region or start not in region:
            return None
        if any(has_indirect(b) for b in region):
            return None
        for b in region:
            if any(t not in region for t in succ_map[b]):
                return None
        blk_ends_ret = any(
            (lambda ins: ins and ins[-1].get("mnemonic", "")
             .startswith("ret"))(bmap[b].get("instructions", []))
            for b in region)
        if not blk_ends_ret:
            return None
        if not single_entry(region, head):
            return None
        return region

    tables_by_va: dict[int, list[dict[str, Any]]] = {}
    for jt in jump_tables or []:
        try:
            tables_by_va.setdefault(_va(jt["instruction"]), []).append(jt)
        except (KeyError, ValueError):
            continue

    def table_comments(addr: int) -> list[str]:
        blk = bmap[addr]
        out = []
        for i in blk.get("instructions", []):
            try:
                v = _va(i["va"])
            except ValueError:
                continue
            for jt in tables_by_va.get(v, []):
                out.append(
                    f"/* switch: jump table at {jt['table_va']}, "
                    f"{jt['entry_count']} resolved cases; the case "
                    "taken depends on runtime input */")
        return out

    def switch_match(h: int):
        """A block ending in a resolved jump-table jmp: one case region
        per distinct target, all closed on the merge point (immediate
        post-dominator). Strict: regions must be disjoint single-entry
        (no case falls into another, nothing jumps into the middle), no
        indirect exits, and every table entry must be a block of this
        function. Anything else stays a plain block with its table
        comment."""
        if h in done:
            return None
        ins = bmap[h].get("instructions", [])
        if not ins or ins[-1].get("mnemonic") != "jmp":
            return None
        try:
            tabs = tables_by_va.get(_va(ins[-1]["va"]), [])
        except ValueError:
            return None
        if len(tabs) != 1 or not tabs[0].get("targets"):
            return None
        try:
            tgts = [_va(x) for x in tabs[0]["targets"]]
        except ValueError:
            return None
        mm = re.search(r"\[\s*([a-z0-9]+)\s*\*\s*[48]", 
                       ins[-1].get("operands", "").lower())
        if not mm or any(t not in order_set for t in tgts):
            return None
        m = ipdom(h)
        if m is None or m not in order_set or m in done:
            return None
        uniq: list[int] = []
        for t in tgts:
            if t not in uniq:
                uniq.append(t)
        cases = []
        seen: set[int] = set()
        for t in uniq:
            region = set() if t == m else fwd(t, frozenset({m}))
            if (region & seen or h in region or (region & done)
                    or any(has_indirect(b) for b in region)
                    or (region and not single_entry(region, h))):
                return None
            seen |= region
            cases.append((t, [k for k, x in enumerate(tgts) if x == t],
                          region))
        return mm.group(1), cases, m

    def do_while_match(h: int) -> tuple[set[int], int, str] | None:
        """do { body } while (cond) with h the loop header: some
        conditional foot c inside fwd(h) jumps back toward h on one arm
        and exits on the other. Strict: single entry at h, no side
        exits, no indirect edges, nothing already structured."""
        if h in done:
            return None
        reach = fwd(h)
        for c in sorted(reach):
            if c == h or c in done or c not in bmap:
                continue
            ci = cond_tbl.get(c)
            if not ci:
                continue
            r = (ci[0],)
            ct, cf = ci[1], ci[2]
            for back, exit_addr, arm in ((ct, cf, "true"),
                                         (cf, ct, "false")):
                if back not in order_set or back == c:
                    continue
                if h not in fwd(back) or exit_addr not in order_set:
                    continue
                region = fwd(h) & bwd(c)
                body = region - {c}
                if (h not in body or exit_addr in region
                        or (region & done)
                        or any(has_indirect(b) for b in region)):
                    continue
                ok = True
                for b in body:
                    if b != h and any(p not in region
                                      for p in rev.get(b, [])):
                        ok = False
                        break
                    if any(t2 not in region for t2 in succ_map[b]):
                        ok = False
                        break
                if not ok:
                    continue
                cond = r[0] if arm == "true" else _not(r[0])
                return body, c, cond
        return None

    def self_loop_match(h: int) -> str | None:
        """A block that conditionally jumps back to its own start and
        otherwise falls through to the next block is `do { body }
        while (cond);`. Strict: the exit must be the implicit
        fallthrough block, the block must not be a function entry that
        other code re-enters mid-way, and it may hold no indirect edge."""
        if h in done or h not in order_set:
            return None
        ci = cond_tbl.get(h)
        if not ci or has_indirect(h):
            return None
        c, t, f = ci
        if t == h and f != h:
            cond, exit_addr = c, f
        elif f == h and t != h:
            cond, exit_addr = _not(c), t
        else:
            return None
        if exit_addr != fallthrough_target(h) or exit_addr not in order_set:
            return None
        return cond

    def structure_region(allowed: set[int], indent: str,
                         drop_ok: frozenset, depth: int = 0,
                         loop_ctx: tuple[int, int] | None = None
                         ) -> list[str]:
        lines: list[str] = []
        if depth > 12:  # pathological nesting: keep stage-1 lines
            for a in sorted(allowed):
                if a not in done:
                    done.add(a)
                    lines.extend(indent + l
                                 for l in lift_in_region(
                                     a, drop_ok, loop_ctx))
            return lines
        for cur in sorted(allowed):
            if cur in done or cur not in allowed:
                continue
            lines.append(indent + f"\x00L{cur:x}")
            blk = bmap[cur]
            sw = switch_match(cur)
            if sw is not None:
                sel, cases, m = sw
                done.add(cur)
                for i in blk.get("instructions", [])[:-1]:
                    line = lift_instruction(i, imports)
                    if line:
                        lines.append(indent + line)
                lines.append(indent + f"switch ({sel}) {{")
                for tgt, idxs, region in cases:
                    for k in idxs:
                        lines.append(indent + f"    case {k}:")
                    if region:
                        # No loop_ctx into case regions: a `break;`
                        # there would exit the switch, not the loop.
                        lines.extend(structure_region(
                            region, indent + "        ",
                            frozenset({m}), depth + 1))
                    lines.append(indent + "        break;")
                lines.append(indent + "}")
                continue
            ci = cond_tbl.get(cur)
            if ci and cur in (ci[1], ci[2]):
                # Self-looping block. Region matching below does not model
                # a block that jumps to itself (it can emit an early-return
                # guard and silently lose the back edge), so decide here:
                # a proper do-while, or explicit gotos. Never a guard.
                sl = self_loop_match(cur)
                done.add(cur)
                if sl is not None:
                    lines.append(indent + "do {")
                    lines.extend(indent + "    " + l
                                 for l in _head_body(bmap[cur]))
                    lines.append(indent + f"}} while ({sl});")
                else:
                    lines.extend(indent + l
                                 for l in lift_in_region(
                                     cur, drop_ok, loop_ctx))
                continue
            structured = False
            if ci:
                cond, t, f = ci
                if t in order_set and f in order_set and t != f:
                    # WHILE: one arm reaches back to this head.
                    loop_arm = None
                    for body_addr, arm in ((t, "true"), (f, "false")):
                        if body_addr != cur and cur in fwd(body_addr):
                            loop_arm = (body_addr, arm)
                            break
                    if loop_arm:
                        body_addr, arm = loop_arm
                        exit_addr = f if body_addr == t else t
                        # Body: everything the loop arm reaches without
                        # passing through the header or the exit. Edges
                        # out of the body may only go back to the header
                        # (continue / the back edge) or to the single
                        # exit (break); any other out-edge means the
                        # shape is not a plain while and is refused. A
                        # body block that only returns is fine: ret has
                        # no successors.
                        body = fwd(body_addr,
                                   frozenset({cur, exit_addr}))
                        outs = {x for b in body for x in succ_map[b]
                                if x not in body}
                        if (body and exit_addr not in body
                                and outs <= {cur, exit_addr}
                                and cur in outs
                                and not (body & done)
                                and not any(has_indirect(b) for b in body)
                                and single_entry(body, cur)):
                            done.add(cur)
                            c = cond if arm == "true" else _not(cond)
                            hb = _head_body(blk)
                            if hb:
                                # the header's own instructions run on
                                # every iteration, before the test:
                                # while (1) { head; if (!c) break; ... }
                                lines.append(indent + "while (1) {")
                                lines.extend(indent + "    " + l for l in hb)
                                lines.append(indent + f"    if ({_not(c)}) break;")
                            else:
                                lines.append(indent + f"while ({c}) {{")
                            lines.extend(structure_region(
                                body, indent + "    ",
                                frozenset({cur}), depth + 1,
                                (cur, exit_addr)))
                            lines.append(indent + "}")
                            structured = True
                    if not structured:
                        # EARLY RETURN: one arm is terminal, the other
                        # is the function's continuation.
                        term = None
                        for arm_addr, arm in ((t, "true"), (f, "false")):
                            other = f if arm_addr == t else t
                            region = terminal_arm(arm_addr, cur)
                            if (region and cur not in region
                                    and not (region & done)
                                    and other in order_set
                                    and other not in region):
                                term = (region, arm)
                                break
                        if term:
                            region, arm = term
                            done.add(cur)
                            lines.extend(indent + l
                                         for l in _head_body(blk))
                            c = cond if arm == "true" else _not(cond)
                            lines.append(indent + f"if ({c}) {{")
                            lines.extend(structure_region(
                                region, indent + "    ",
                                frozenset(), depth + 1, loop_ctx))
                            lines.append(indent + "}")
                            structured = True
                    if not structured:
                        # IF/ELSE diamond: immediate post-dominator is
                        # the merge; arms are everything reached without
                        # passing through it.
                        m = ipdom(cur)
                        if _diag is not None:
                            why = ("no_ipdom" if m is None else
                                   "ipdom_outside" if m not in order_set else
                                   "ipdom_done" if m in done else "shape")
                            _diag[why] = _diag.get(why, 0) + 1
                        if (m is not None and m in order_set
                                and m not in done):
                            then_set = (set() if t == m else
                                        fwd(t, frozenset({m})))
                            else_set = (set() if f == m else
                                        fwd(f, frozenset({m})))
                            if _diag is not None:
                                bad = []
                                if not (then_set or else_set):
                                    bad.append("empty")
                                if cur in then_set or cur in else_set:
                                    bad.append("loop_back")
                                if then_set & else_set:
                                    bad.append("arms_overlap")
                                if (then_set | else_set) & done:
                                    bad.append("arm_done")
                                if any(has_indirect(b)
                                       for b in then_set | else_set):
                                    bad.append("indirect")
                                if then_set and not single_entry(then_set, cur):
                                    bad.append("then_side_entry")
                                if else_set and not single_entry(else_set, cur):
                                    bad.append("else_side_entry")
                                k = "OK" if not bad else "+".join(bad)
                                _diag["R:" + k] = _diag.get("R:" + k, 0) + 1
                            if ((then_set or else_set)
                                    and cur not in then_set
                                    and cur not in else_set
                                    and not (then_set & else_set)
                                    and not ((then_set | else_set) & done)
                                    and not any(has_indirect(b)
                                                for b in then_set | else_set)
                                    and (not then_set
                                         or single_entry(then_set, cur))
                                    and (not else_set
                                         or single_entry(else_set, cur))):
                                done.add(cur)
                                lines.extend(indent + l
                                             for l in _head_body(blk))
                                if then_set and else_set:
                                    lines.append(indent + f"if ({cond}) {{")
                                    lines.extend(structure_region(
                                        then_set, indent + "    ",
                                        frozenset({m}), depth + 1,
                                        loop_ctx))
                                    lines.append(indent + "} else {")
                                    lines.extend(structure_region(
                                        else_set, indent + "    ",
                                        frozenset({m}), depth + 1,
                                        loop_ctx))
                                    lines.append(indent + "}")
                                elif then_set:
                                    lines.append(indent + f"if ({cond}) {{")
                                    lines.extend(structure_region(
                                        then_set, indent + "    ",
                                        frozenset({m}), depth + 1,
                                        loop_ctx))
                                    lines.append(indent + "}")
                                else:
                                    lines.append(
                                        indent + f"if ({_not(cond)}) {{")
                                    lines.extend(structure_region(
                                        else_set, indent + "    ",
                                        frozenset({m}), depth + 1,
                                        loop_ctx))
                                    lines.append(indent + "}")
                                structured = True
            if not structured:
                dw = do_while_match(cur)
                if dw is not None:
                    body, foot, cond = dw
                    done.add(foot)
                    lines.append(indent + "do {")
                    lines.extend(structure_region(
                        body, indent + "    ",
                        frozenset({cur}), depth + 1, loop_ctx))
                    # the foot's own non-condition instructions (increments
                    # etc.) belong to each iteration's tail
                    lines.extend(indent + "    " + l
                                 for l in _head_body(bmap[foot]))
                    lines.append(indent + f"}} while ({cond});")
                else:
                    done.add(cur)
                    lines.extend(indent + l
                                 for l in lift_in_region(
                                     cur, drop_ok, loop_ctx))
        return lines

    lines = structure_region(order_set, "", frozenset())
    # labels: keep only those some goto targets; a goto whose target block
    # sits inside a structured construct has no label and says so.
    labelled = {int(m.group(1), 16) for ln in lines
                for m in [re.search(r"\x00L([0-9a-f]+)$", ln)] if m}
    final: list[str] = []
    for ln in lines:
        m = re.search(r"\x00L([0-9a-f]+)$", ln)
        if m:
            if int(m.group(1), 16) in gotos:
                pad = ln[:m.start()]
                final.append(f"{pad}loc_{int(m.group(1), 16):08X}:")
            continue
        g = re.search(r"goto loc_([0-9A-F]{8,16});", ln)
        if g and int(g.group(1), 16) not in labelled:
            ln += "  /* target is inside a structured construct */"
        # A direct jmp to a block outside this function leaves it: a tail
        # call (or a jump into shared code). Say so instead of leaving a
        # raw asm branch; the target address is kept.
        tj = re.search(r"/\* asm: jmp (0x[0-9a-f]+) \*/", ln)
        if tj:
            tgt = int(tj.group(1), 16)
            if tgt in bmap and tgt not in fn_block_set:
                ln = ln.replace(
                    tj.group(0),
                    f"return sub_{tgt:08X}();  /* jmp leaves this function "
                    f"(tail call or shared code) */", 1)
        final.append(ln)
    lines = _prettify(_forify(final))
    header = [f"// {name} - stage-2 lifting: if/else, early returns,"
              " while/do-while/for loops, switch, && / || structured;",
              "// branches that fit none of these shapes are explicit"
              " gotos (a goto is NOT structure);",
              "// no type recovery; unlifted instructions keep asm"
              " comments;",
              "// comparisons: < <= > >= is the signed compare (what C means"
              " for an int); '/* unsigned */' marks the unsigned form;",
              f"// structured over {len(order)} blocks."]
    body = "\n".join("    " + ln for ln in lines)
    return (f"void {name}(void) {{\n" + "\n".join(header)
            + f"\n{body}\n}}")

def lift_function(name: str, instructions: list[dict[str, Any]],
                  imports: dict[int, tuple[str, str]] | None = None
                  ) -> str:
    """A whole function -> a pseudocode block with an honest header."""
    lines = [f"// {name} - stage-1 lifting: straight-line + calls only;",
             "// no type recovery (all values unknown-width ints), no"
             " control-flow structuring;",
             "// unrecognized instructions are preserved as asm comments."]
    lifted = 0
    for ins in instructions:
        line = lift_instruction(ins, imports)
        if line:
            if not line.startswith("/* asm:"):
                lifted += 1
            lines.append("    " + line if not line.startswith("//")
                         else line)
    lines.insert(3, f"// lifted {lifted}/{len(instructions)} instructions.")
    body_lines = _prettify(lines[4:])
    body = "\n".join("    " + ln if not ln.startswith(("//", "    "))
                     else ln for ln in body_lines)
    header = "\n".join(lines[:4])
    return f"void {name}(void) {{\n{header}\n{body}\n}}"

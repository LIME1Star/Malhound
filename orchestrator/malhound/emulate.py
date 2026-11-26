"""Unicorn-based micro-emulation for simple decode stubs (PRD depth track).

Purpose: recover strings and buffers that only exist after a self-decoding
loop runs - the common case in packed malware where a stub XOR-decodes the
payload in place. This is STATIC emulation inside the orchestrator process:
the sample's instructions run in Unicorn's CPU emulator, never on the host
CPU. It is not dynamic analysis and does not replace the isolated-VM path.

Hard limits, always on:
  - instruction-count cap per run (default 200k)
  - wall-clock cap (default 5s)
  - no host syscalls, no host memory access: only mapped image + stack
  - API calls and unknown memory references stop the emulation and are
    reported, not simulated silently

Recovered buffers are reported with the emulated range and the method;
emulation coverage is stated honestly.
"""
from __future__ import annotations

import string as _string
from typing import Any

from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_MODE_64, UcError
from unicorn.x86_const import UC_X86_REG_RIP, UC_X86_REG_EIP

from .core import parse_pe
from .rdisasm import _Image

STACK_VA = 0x00100000
STACK_SIZE = 0x40000

_PRINT_MIN = 4


def _hx(s: str | None) -> int:
    return int(s, 16) if s else 0


def _extract_ascii(buf: bytes, min_len: int = _PRINT_MIN) -> list[tuple[str, int]]:
    out, start = [], -1
    for i, b in enumerate(buf):
        if 0x20 <= b < 0x7F:
            if start < 0:
                start = i
        else:
            if start >= 0 and i - start >= min_len:
                out.append((buf[start:i].decode("ascii"), start))
            start = -1
    if start >= 0 and len(buf) - start >= min_len:
        out.append((buf[start:].decode("ascii"), start))
    return out


def emulate_range(data: bytes, start_rva: int, *,
                  max_instructions: int = 200_000,
                  timeout_s: float = 5.0) -> dict[str, Any]:
    """Emulate from start_rva until a ret/exit/invalid state or the caps.

    Returns newly-readable strings with where they appeared, plus an
    explicit account of what stopped the emulation."""
    result = parse_pe(data)
    out: dict[str, Any] = {
        "parse_status": result.status,
        "ran": False,
        "recovered": [],
        "stop_reason": None,
        "limitations": [
            "Micro-emulation covers self-contained decode stubs only; "
            "API calls, imports and external memory stop it. It is static "
            "emulation in a CPU emulator, not execution of the sample.",
        ],
    }
    if not result.is_pe:
        out["stop_reason"] = "not a supported PE"
        return out

    st = result.structure
    is64 = bool(st.get("pe32plus"))
    image = _Image(data, st)
    start_va = image.base + start_rva
    if not image.executable(start_va):
        out["stop_reason"] = f"start RVA 0x{start_rva:x} is not in an executable region"
        return out

    uc = Uc(UC_ARCH_X86, UC_MODE_64 if is64 else UC_MODE_32)
    # Map the image regions.
    for r in image.regions:
        size = (len(r["bytes"]) + 0xFFF) & ~0xFFF
        uc.mem_map(r["va"], size)
        uc.mem_write(r["va"], bytes(r["bytes"]))
    uc.mem_map(STACK_VA, STACK_SIZE)
    sp = STACK_VA + STACK_SIZE - 0x100
    if is64:
        uc.reg_write(0x0000002B, sp)  # UC_X86_REG_RSP value differs; use id below
    from unicorn.x86_const import (UC_X86_REG_RSP, UC_X86_REG_ESP)
    uc.reg_write(UC_X86_REG_RSP if is64 else UC_X86_REG_ESP, sp)
    uc.reg_write(UC_X86_REG_RIP if is64 else UC_X86_REG_EIP, start_va)

    snapshot_before: dict[str, bytes] = {
        r["name"]: uc.mem_read(r["va"], len(r["bytes"])) for r in image.regions
    }

    counts = {"n": 0}
    stop = {"reason": None}

    def hook(uc_, address, size, user):
        counts["n"] += 1
        if counts["n"] >= max_instructions:
            stop["reason"] = f"instruction cap ({max_instructions}) reached"
            uc_.emu_stop()
            return
        ins = uc_.mem_read(address, size)
        if ins and ins[0] == 0xC3:  # ret
            stop["reason"] = "reached ret (end of stub)"
            uc_.emu_stop()

    uc.hook_add(1, hook)  # UC_HOOK_CODE

    import time
    t0 = time.time()
    try:
        uc.emu_start(start_va, 0, timeout=int(timeout_s * 1_000_000),
                     count=max_instructions)
    except UcError as exc:
        stop["reason"] = stop["reason"] or f"emulation stopped: {exc}"
    except Exception as exc:  # invalid memory, unmapped read of import, etc.
        stop["reason"] = stop["reason"] or f"stopped at unmapped/unsupported state: {exc}"
    elapsed = time.time() - t0

    if stop["reason"] is None:
        stop["reason"] = "emulation window exhausted"

    # Diff image regions for newly-readable strings.
    recovered = []
    for r in image.regions:
        after = bytes(uc.mem_read(r["va"], len(r["bytes"])))
        before = bytes(snapshot_before[r["name"]])
        if after == before:
            continue
        # Find changed spans and extract strings from them.
        i = 0
        n = len(after)
        while i < n:
            if after[i] != before[i]:
                j = i
                while j < n and after[j] != before[j]:
                    j += 1
                span = after[max(0, i - 16):min(n, j + 64)]
                for s, off in _extract_ascii(span):
                    recovered.append({
                        "value": s,
                        "va": f"0x{r['va'] + max(0, i - 16) + off:x}",
                        "section": r["name"],
                    })
                i = j
            else:
                i += 1
    # Also scan the stack for strings the stub built there.
    stack_after = bytes(uc.mem_read(STACK_VA, STACK_SIZE))
    for s, off in _extract_ascii(stack_after):
        recovered.append({"value": s,
                          "va": f"0x{STACK_VA + off:x}",
                          "section": "stack"})

    out.update({
        "ran": True,
        "instructions_executed": counts["n"],
        "elapsed_s": round(elapsed, 3),
        "stop_reason": stop["reason"],
        "recovered": recovered[:500],
        "recovered_count": len(recovered),
    })
    for rec in out["recovered"]:
        rec["method"] = "micro_emulation"
        rec["note"] = ("Recovered by CPU emulation of a decode stub. The "
                       "string materializes only when this path runs.")
    return out


def find_decode_stub_candidates(data: bytes) -> list[dict[str, Any]]:
    """Locate likely decode-loop entry points: small loops containing an XOR
    with a memory destination. Returns RVAs to feed emulate_range."""
    from .rdisasm import _Image
    import capstone
    result = parse_pe(data)
    if not result.is_pe:
        return []
    st = result.structure
    is64 = bool(st.get("pe32plus"))
    md = capstone.Cs(capstone.CS_ARCH_X86,
                     capstone.CS_MODE_64 if is64 else capstone.CS_MODE_32)
    image = _Image(data, st)
    candidates = []
    for r in image.regions:
        if not r["exec"]:
            continue
        insns = list(md.disasm(r["bytes"], r["va"]))
        # backward jumps with an xor inside the loop body
        for idx, ins in enumerate(insns):
            m = ins.mnemonic
            if not (m.startswith("j") or m.startswith("loop")):
                continue
            ops = ins.op_str.split()
            if not ops or not ops[0].startswith("0x"):
                continue
            try:
                tgt = int(ops[0], 16)
            except ValueError:
                continue
            if tgt >= ins.address:  # only backward jumps = loops
                continue
            body = [i for i in insns if tgt <= i.address < ins.address]
            if len(body) > 64:
                continue
            if any(i.mnemonic == "xor" and "[" in i.op_str for i in body):
                candidates.append({
                    "loop_start_rva": f"0x{tgt - image.base:x}",
                    "loop_back_va": f"0x{ins.address:x}",
                    "body_instructions": len(body),
                    "note": "Small loop with XOR-to-memory: candidate decode "
                            "stub for emulation.",
                })
    return candidates[:50]

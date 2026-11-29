"""Encoded-string recovery (PRD 8.3 extension): single-byte XOR and stack
strings.

Honesty rules:
  - recovered strings are labeled with the decoding method and key;
  - a decoded string is still a string in the file: recovery shows what is
    present, never that it was used at runtime;
  - multi-byte/rolling XOR and runtime-generated strings are out of scope
    and stated as a limitation.
"""
from __future__ import annotations

import string as _string
from typing import Any

# Markers worth XOR-hunting. Kept short on purpose: hits trigger full
# extraction around the hit, so markers only need to be distinctive.
_MARKERS = [b"http://", b"https://", b"cmd.exe", b"powershell",
            b"Software\\", b"kernel32", b"This program",
            b"Mozilla/", b"botnet", b"/gate", b".onion"]

_PRINTABLE = set(bytes(_string.printable, "ascii")) - set(b"\x0b\x0c\r\n\t")


def _extract_ascii(buf: bytes, min_len: int = 5) -> list[tuple[str, int]]:
    out = []
    start = -1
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


def xor_single_byte(data: bytes, min_len: int = 5,
                    max_keys: int = 255) -> list[dict[str, Any]]:
    """Hunt single-byte-XOR-encoded strings.

    For each key, encoded markers are searched in the raw bytes; only keys
    with at least one marker hit pay for a full decode+extract pass. This
    keeps whole-file cost proportional to hits, not keys.
    """
    findings: list[dict[str, Any]] = []
    for key in range(1, max_keys + 1):
        hits: list[tuple[bytes, int]] = []
        for marker in _MARKERS:
            enc = bytes(b ^ key for b in marker)
            pos = 0
            while True:
                i = data.find(enc, pos)
                if i < 0:
                    break
                hits.append((marker, i))
                pos = i + 1
                if len(hits) > 50:
                    break
        if not hits:
            continue
        decoded = bytes(b ^ key for b in data)
        strings = [
            {"value": s, "file_offset": f"0x{off:x}"}
            for s, off in _extract_ascii(decoded, min_len)
        ][:500]
        findings.append({
            "method": "xor_single_byte",
            "key": f"0x{key:02x}",
            "marker_hits": len(hits),
            "strings": strings,
            "note": "Recovered by XOR 0x%02x over the file image. Presence "
                    "does not show runtime use." % key,
        })
    return findings


def xor_recovered_values(findings: list[dict[str, Any]]) -> list[str]:
    """Flat list of recovered string values from xor_single_byte findings.
    Single place that knows the finding shape, so consumers cannot drift."""
    return [s["value"] for f in findings for s in f.get("strings", [])]


def stack_strings(instructions: list[dict[str, Any]],
                  min_len: int = 4) -> list[dict[str, Any]]:
    """Reconstruct strings built by immediate byte writes to stack slots.

    Handles the common `mov byte ptr [rbp - N], imm8` pattern (and esp-based
    frames). Groups writes by frame, sorts by slot offset, and emits a
    candidate string per contiguous run.
    """
    # Collect (va, slot, byte) writes.
    writes: list[tuple[int, int, int]] = []
    for ins in instructions:
        if ins.get("mnemonic") != "mov":
            continue
        ops = ins.get("operands", "")
        # e.g. "byte ptr [rbp - 0x41], 0x63"
        if "ptr [" not in ops or "," not in ops:
            continue
        dst, _, src = ops.partition(",")
        if "byte ptr" not in dst:
            continue
        if "rbp" not in dst and "esp" not in dst and "rsp" not in dst:
            continue
        src = src.strip()
        if not src.startswith("0x"):
            continue
        try:
            val = int(src, 16) & 0xFF
        except ValueError:
            continue
        # parse slot offset
        slot = 0
        inner = dst.split("[", 1)[1].rstrip("]").strip()
        inner = inner.replace("rbp", "").replace("rsp", "").replace("esp", "")
        inner = inner.replace(" ", "")
        try:
            if inner.startswith("-"):
                slot = -int(inner[1:], 16)
            elif inner.startswith("+"):
                slot = int(inner[1:], 16)
            elif inner == "":
                slot = 0
            else:
                continue
        except ValueError:
            continue
        writes.append((int(ins["va"], 16), slot, val))

    if not writes:
        return []

    # Group into runs: consecutive instructions, slots ascending or
    # descending by 1, within a small VA window.
    writes.sort()
    runs: list[list[tuple[int, int, int]]] = []
    current: list[tuple[int, int, int]] = []
    for w in writes:
        if current:
            last_va, last_slot, _ = current[-1]
            if w[0] - last_va <= 24 and abs(w[1] - last_slot) == 1:
                current.append(w)
                continue
            runs.append(current)
        current = [w]
    if current:
        runs.append(current)

    out = []
    for run in runs:
        if len(run) < min_len:
            continue
        ordered = sorted(run, key=lambda w: w[1])
        chars = bytes(v for _, _, v in ordered)
        if not all(b in _PRINTABLE for b in chars):
            continue
        text = chars.decode("ascii")
        if len(text.strip()) < min_len:
            continue
        out.append({
            "method": "stack_string",
            "value": text,
            "first_write_va": f"0x{run[0][0]:x}",
            "writes": len(run),
            "note": "Reconstructed from immediate stack writes; the string "
                    "exists only when this code path executes.",
        })
    return out

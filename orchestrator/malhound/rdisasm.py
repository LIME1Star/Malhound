"""Recursive-descent disassembly with a real control-flow graph.

Complements malhound.disasm (linear sweep). Recursive descent follows the
control flow from known roots (entry point, exports, call targets), builds
basic blocks with typed edges, resolves switch jump tables where the table
bytes are readable in the image, and separates reached code from unreached
bytes instead of guessing that everything is code.

Model:
  - Function: start VA + set of block start VAs. Functions found from calls
    are candidates (heuristic, labeled as such).
  - Block: consecutive instructions ending in a control transfer or at a
    known boundary. Edges: fallthrough | jump | cond_true | cond_false |
    call | call_return | indirect.
  - Unreached bytes are reported as data/unanalyzed with the reason, never
    silently disassembled as code.
"""
from __future__ import annotations

import bisect
import struct
from typing import Any, Iterable

import capstone

from .core import parse_pe


class RangeSet:
    """Set of ints stored as sorted disjoint half-open [lo, hi) ranges.

    Replaces a set[int] of covered byte addresses (MH-018): memory grows
    with the number of ranges, not the number of bytes.
    """

    def __init__(self) -> None:
        self._lo: list[int] = []
        self._hi: list[int] = []

    def add_range(self, lo: int, hi: int) -> None:
        if hi <= lo:
            return
        i = bisect.bisect_left(self._hi, lo)  # first range ending >= lo
        j = i
        while j < len(self._lo) and self._lo[j] <= hi:
            lo = min(lo, self._lo[j])
            hi = max(hi, self._hi[j])
            j += 1
        self._lo[i:j] = [lo]
        self._hi[i:j] = [hi]

    def __contains__(self, x: int) -> bool:
        i = bisect.bisect_right(self._lo, x) - 1
        return i >= 0 and x < self._hi[i]

    def count_in(self, lo: int, hi: int) -> int:
        """Number of members in [lo, hi)."""
        n = 0
        i = bisect.bisect_right(self._hi, lo)
        while i < len(self._lo) and self._lo[i] < hi:
            n += min(hi, self._hi[i]) - max(lo, self._lo[i])
            i += 1
        return n

    def range_count(self) -> int:
        return len(self._lo)


def _hx(s: str | None) -> int:
    return int(s, 16) if s else 0


# Conditional jumps: a block ending in one of these does not fall through
# blindly, it branches. Used only to tell a closed block end from an open one.
_JCC_NAMES = {"je", "jz", "jne", "jnz", "jl", "jle", "jg", "jge",
              "jb", "jbe", "ja", "jae", "js", "jns", "jo", "jno",
              "jp", "jnp", "jpe", "jpo", "jcxz", "jecxz", "jrcxz"}


class _Image:
    """Mapped view of the PE: VA <-> file bytes for readable/executable
    regions."""

    def __init__(self, data: bytes, structure: dict[str, Any]):
        self.data = data
        self.structure = structure
        self.base = _hx(structure.get("optional_header", {}).get("image_base"))
        self.regions: list[dict[str, Any]] = []
        for s in structure.get("sections", []):
            raw_off = _hx(s["raw_offset"])
            raw_size = min(_hx(s["raw_size"]), len(data) - raw_off)
            if raw_size <= 0:
                continue
            self.regions.append({
                "name": s["name"],
                "va": self.base + _hx(s["virtual_address"]),
                "bytes": data[raw_off:raw_off + raw_size],
                "exec": "x" in s.get("permissions", ""),
                "read": "r" in s.get("permissions", ""),
            })

    def region_at(self, va: int) -> dict[str, Any] | None:
        for r in self.regions:
            if r["va"] <= va < r["va"] + len(r["bytes"]):
                return r
        return None

    def read(self, va: int, n: int) -> bytes | None:
        r = self.region_at(va)
        if not r:
            return None
        off = va - r["va"]
        return r["bytes"][off:off + n]

    def executable(self, va: int) -> bool:
        r = self.region_at(va)
        return bool(r and r["exec"])


class CFGBuilder:
    def __init__(self, image: _Image, is64: bool, max_blocks: int = 200_000):
        self.image = image
        self.md = capstone.Cs(capstone.CS_ARCH_X86,
                              capstone.CS_MODE_64 if is64 else capstone.CS_MODE_32)
        self.md.detail = True
        self.max_blocks = max_blocks
        self.blocks: dict[int, dict[str, Any]] = {}
        self.edges: list[dict[str, Any]] = []
        self.functions: dict[int, dict[str, Any]] = {}
        self.jump_tables: list[dict[str, Any]] = []
        self.limitations: list[str] = []
        self.visited_block_starts: set[int] = set()
        self.covered_bytes = RangeSet()
        self._starts: list[int] = []  # sorted block starts, for split lookup
        self._edge_pairs: set[tuple[int, int]] = set()  # (src, dst) dedup
        # original block start -> block now owning its terminator, so
        # edges added after a split still come from the right block
        self._edge_src: dict[int, int] = {}
        # indexes so a block split is not O(all edges + all functions)
        self._edges_from: dict[str, list[dict[str, Any]]] = {}
        self._block_fn: dict[str, int] = {}
        self.ownership: dict[str, int] = {}

    # -- helpers ------------------------------------------------------

    def _disasm_one(self, va: int):
        code = self.image.read(va, 16)
        if not code:
            return None
        for ins in self.md.disasm(code, va, count=1):
            return ins
        return None

    def _resolve_src(self, src: int) -> int:
        while src in self._edge_src:
            src = self._edge_src[src]
        return src

    def _add_edge(self, src: int, dst: int, kind: str) -> None:
        if src >= 0:
            src = self._resolve_src(src)
        pair = (src, dst)
        if pair in self._edge_pairs:
            return  # one edge per (from, to); first discovery's type wins
        self._edge_pairs.add(pair)
        e = {"from": f"0x{src:x}" if src >= 0 else "0x-1",
             "to": f"0x{dst:x}" if dst >= 0 else "0x-1",
             "type": kind}
        self.edges.append(e)
        self._edges_from.setdefault(e["from"], []).append(e)

    def _covering_block(self, va: int) -> int | None:
        """Start of the already-built block whose span strictly contains
        va (a branch target that landed mid-block), else None."""
        i = bisect.bisect_left(self._starts, va)
        if i > 0:
            s = self._starts[i - 1]
            if s < va and va <= int(self.blocks[s]["end"], 16):
                return s
        return None

    def _split_block(self, start: int, va: int) -> bool:
        """Split the block at `start` into head [start, va) and a new
        tail block at va. The tail inherits the terminator's out-edges
        and the function's block list gains the tail. Returns False if
        va does not fall on an instruction boundary inside the block."""
        blk = self.blocks[start]
        insns = blk["instructions"]
        idx = next((k for k, x in enumerate(insns)
                    if int(x["va"], 16) == va), None)
        if idx is None or idx == 0:
            return False
        head, tail = insns[:idx], insns[idx:]
        old_end = blk["end"]
        blk["instructions"] = head
        blk["end"] = head[-1]["va"]
        blk["instruction_count"] = len(head)
        self.blocks[va] = {
            "start": f"0x{va:x}",
            "end": old_end,
            "instruction_count": len(tail),
            "instructions": tail,
        }
        bisect.insort(self._starts, va)
        self.visited_block_starts.add(va)
        self._edge_src[start] = va
        src_hex, dst_hex = f"0x{start:x}", f"0x{va:x}"
        moved = self._edges_from.pop(src_hex, [])
        self._edges_from[dst_hex] = moved
        for e in moved:
            if True:
                to = -1 if e["to"] == "0x-1" else int(e["to"], 16)
                self._edge_pairs.discard((start, to))
                e["from"] = dst_hex
                self._edge_pairs.add((va, to))
        # head now falls through into the tail
        self._edge_pairs.add((start, va))
        ne = {"from": src_hex, "to": dst_hex, "type": "jump"}
        self.edges.append(ne)
        self._edges_from[src_hex] = [ne]
        owner = self._block_fn.get(src_hex)
        if owner is not None:
            self.functions[owner]["blocks"].append(dst_hex)
            self._block_fn[dst_hex] = owner
        return True

    def _new_function(self, va: int, kind: str, candidate: bool) -> None:
        if va not in self.functions:
            self.functions[va] = {
                "va": f"0x{va:x}", "kind": kind, "candidate": candidate,
                "blocks": [], "note": (
                    "Declared root." if not candidate else
                    "Heuristic function start (call target). Not a guaranteed "
                    "function boundary."),
            }

    # -- jump tables ---------------------------------------------------

    def _resolve_base_register(self, block_insns, jmp_ins, reg_id) -> int | None:
        """Same-block backward scan for the last definition of the jump
        table's base register. Only two definers are understood:
        `lea r, [rip/eip + disp]` and `mov r, imm`. Any other definition
        means the base is data-flow we do not model: return None, never
        guess."""
        for prev in reversed(block_insns):
            if prev.address >= jmp_ins.address or not prev.operands:
                continue
            dst = prev.operands[0]
            if dst.type != capstone.x86.X86_OP_REG or dst.reg != reg_id:
                continue
            if prev.mnemonic == "lea" and len(prev.operands) > 1 and \
                    prev.operands[1].type == capstone.x86.X86_OP_MEM:
                m = prev.operands[1].mem
                if m.base in (capstone.x86.X86_REG_RIP, capstone.x86.X86_REG_EIP):
                    return prev.address + prev.size + m.disp
                if m.base == 0 and m.index == 0:
                    return m.disp
                return None
            if prev.mnemonic == "mov" and len(prev.operands) > 1 and \
                    prev.operands[1].type == capstone.x86.X86_OP_IMM:
                return prev.operands[1].imm
            return None
        return None

    def _case_bound(self, block_insns, jmp_ins, index_id) -> int | None:
        """Same-block backward scan for `cmp index_reg, imm` bounding the
        switch. Returns the entry count cap, or None when unknown."""
        for prev in reversed(block_insns):
            if prev.address >= jmp_ins.address or not prev.operands:
                continue
            dst = prev.operands[0]
            if dst.type != capstone.x86.X86_OP_REG or dst.reg != index_id:
                continue
            if prev.mnemonic == "cmp" and len(prev.operands) > 1 and \
                    prev.operands[1].type == capstone.x86.X86_OP_IMM:
                return prev.operands[1].imm + 1
            return None  # redefined some other way; bound unknown
        return None

    def _predecessor_insns(self, block_va: int, max_preds: int = 4,
                           max_insns: int = 64):
        """Decoded instruction lists of already-visited blocks that branch to
        block_va. Bounded; used to extend jump-table base resolution one hop
        back when the base register is defined in a predecessor block."""
        preds: list[list] = []
        for e in reversed(self.edges):
            if e["to"] != f"0x{block_va:x}":
                continue
            src = int(e["from"], 16)
            if src not in self.blocks:
                continue
            insns = []
            va = src
            for _ in range(max_insns):
                one = self._disasm_one(va)
                if one is None:
                    break
                insns.append(one)
                if va + one.size >= int(self.blocks[src]["end"], 16) + 1:
                    break
                va += one.size
            if insns:
                preds.append(insns)
            if len(preds) >= max_preds:
                break
        return preds

    def _try_jump_table(self, ins, block_va: int, block_insns) -> list[int]:
        """Resolve switch tables by reading the table from the image.
        Handles `jmp [idx*scale + disp]` (absolute base) and
        `jmp [base + idx*scale]` where the base register's same-block
        definition is a lea/mov constant (Go/MSVC register-relative form).
        Only entries pointing into executable regions are accepted; the
        count is bounded."""
        if ins.mnemonic != "jmp" or not ins.operands:
            return []
        op = ins.operands[0]
        if op.type != capstone.x86.X86_OP_MEM:
            return []
        mem = op.mem
        if mem.index == 0 or mem.scale not in (4, 8):
            return []
        resolution = "absolute-table"
        if mem.base:
            table_va = self._resolve_base_register(block_insns, ins, mem.base)
            if table_va is None:
                # one hop back: the base may be defined in a predecessor
                # block (Go often splits the bounds check and the lea/jmp
                # across a conditional branch)
                for pred in self._predecessor_insns(block_va):
                    table_va = self._resolve_base_register(
                        pred + list(block_insns), ins, mem.base)
                    if table_va is not None:
                        resolution = "register-base-pred"
                        break
            else:
                resolution = "register-base"
            if table_va is None:
                return []
        else:
            table_va = mem.disp
        bound = self._case_bound(block_insns, ins, mem.index)
        if bound is None and mem.base:
            for pred in self._predecessor_insns(block_va):
                bound = self._case_bound(pred + list(block_insns), ins,
                                         mem.index)
                if bound is not None:
                    break
        limit = min(256, bound) if bound else 256
        targets: list[int] = []
        fmt, width = ("<Q", 8) if mem.scale == 8 else ("<I", 4)
        for i in range(limit):  # bounded scan
            raw = self.image.read(table_va + i * width, width)
            if not raw or len(raw) < width:
                break
            (val,) = struct.unpack(fmt, raw)
            if self.image.base and val < self.image.base:
                val += self.image.base
            if not self.image.executable(val):
                break
            targets.append(val)
        if targets:
            self.jump_tables.append({
                "instruction": f"0x{ins.address:x}",
                "table_va": f"0x{table_va:x}",
                "entry_count": len(targets),
                # case targets in table order (index i -> targets[i]),
                # duplicates kept: several indices may share a target
                "targets": [f"0x{t:x}" for t in targets],
                "resolution": resolution,
                "note": ("Resolved by reading the table from the image"
                         + (" (table base from a lea/mov definition of "
                            "the base register in this block or a "
                            "predecessor)"
                            if resolution.startswith("register-base")
                            else "")
                         + "; the actual case taken depends on runtime "
                         "input."),
            })
            self.limitations.append(
                f"Jump table at 0x{ins.address:x}: resolved {len(targets)} "
                "static cases; tables built or patched at runtime are not "
                "visible statically.")
        return targets

    # -- main descent ---------------------------------------------------

    def descend(self, roots: Iterable[tuple[int, str, bool]]) -> None:
        worklist: list[tuple[int, int | None]] = []  # (va, parent_block_va)
        for va, kind, candidate in roots:
            if self.image.executable(va):
                self._new_function(va, kind, candidate)
                worklist.append((va, None))

        visited_block_starts = self.visited_block_starts
        while worklist and len(self.blocks) < self.max_blocks:
            va, parent = worklist.pop()
            if va in visited_block_starts:
                if parent is not None:
                    self._add_edge(parent, va, "jump")
                continue
            cover = self._covering_block(va)
            if cover is not None:
                # branch into the middle of a built block: split it so
                # the target is a real block boundary, then move on
                self._split_block(cover, va)
                if parent is not None:
                    self._add_edge(parent, va, "jump")
                continue
            if not self.image.executable(va):
                continue

            block_insns = []
            cur = va
            while True:
                if cur != va and cur in visited_block_starts:
                    self._add_edge(va, cur, "jump")
                    break  # fell through into an existing block
                if cur != va and cur in self.covered_bytes:
                    cover = self._covering_block(cur)
                    if cover is not None:
                        self._split_block(cover, cur)
                        self._add_edge(va, cur, "jump")
                    break  # ran into already-covered code mid-stream
                ins = self._disasm_one(cur)
                if ins is None:
                    if block_insns:
                        self.limitations.append(
                            f"Undecodable byte at 0x{cur:x} ended a block; "
                            "possible data or anti-disassembly.")
                    break
                block_insns.append(ins)
                cur_next = cur + ins.size
                m = ins.mnemonic

                if m == "call":
                    tgt = None
                    if ins.operands and ins.operands[0].type == capstone.x86.X86_OP_IMM:
                        tgt = ins.operands[0].imm
                    if tgt is not None and self.image.executable(tgt):
                        self._add_edge(va, tgt, "call")
                        self._new_function(tgt, "call_target", True)
                        worklist.append((tgt, None))
                    else:
                        self._add_edge(va, -1, "call")  # indirect call
                    # calls return: continue the block through fallthrough
                    cur = cur_next
                    continue
                if (m.startswith("j") and m != "jmp") or m.startswith("loop"):
                    # conditional; loop/loope/loopne branch back like jcc (MH-018)
                    tgt = ins.operands[0].imm if ins.operands else None
                    if tgt is not None and self.image.executable(tgt):
                        self._add_edge(va, tgt, "cond_true")
                        worklist.append((tgt, va))
                    self._add_edge(va, cur_next, "cond_false")
                    worklist.append((cur_next, va))
                    cur = cur_next
                    break
                if m == "jmp":
                    tgt = None
                    if ins.operands and ins.operands[0].type == capstone.x86.X86_OP_IMM:
                        tgt = ins.operands[0].imm
                    if tgt is not None and self.image.executable(tgt):
                        self._add_edge(va, tgt, "jump")
                        worklist.append((tgt, va))
                    else:
                        cases = self._try_jump_table(ins, va, block_insns)
                        if cases:
                            for t in cases:
                                self._add_edge(va, t, "jump")
                                worklist.append((t, va))
                        else:
                            self._add_edge(va, -1, "indirect")
                    break
                if m.startswith("ret") or m in ("int3", "ud2"):
                    break
                if cur_next in visited_block_starts:
                    self._add_edge(va, cur_next, "jump")
                    break
                cur = cur_next

            if not block_insns:
                continue
            visited_block_starts.add(va)
            bisect.insort(self._starts, va)
            self.covered_bytes.add_range(
                va, block_insns[-1].address + block_insns[-1].size)
            self.blocks[va] = {
                "start": f"0x{va:x}",
                "end": f"0x{block_insns[-1].address:x}",
                "instruction_count": len(block_insns),
                "instructions": [{
                    "va": f"0x{i.address:x}",
                    "bytes": i.bytes.hex(),
                    "mnemonic": i.mnemonic,
                    "operands": i.op_str,
                } for i in block_insns],
            }
            # attach block to the function that owns its root
            owner = self._find_owner(va)
            if owner is not None:
                self.functions[owner]["blocks"].append(f"0x{va:x}")
                self._block_fn.setdefault(f"0x{va:x}", owner)

    def reached_bytes(self) -> RangeSet:
        return self.covered_bytes

    def _find_owner(self, block_va: int) -> int | None:
        """Nearest function start at or below the block; approximation for
        attribution, not guaranteed ownership."""
        best = None
        for fva in self.functions:
            if fva <= block_va and (best is None or fva > best):
                best = fva
        return best

    def _finalize_ownership(self) -> None:
        """Reassign every block to the function whose entry reaches it.

        The incremental `_find_owner` above attributes a block to the
        nearest function start at or below its address. That is wrong for
        code that sits above its own function's start, or below a later
        function's start: behaviours then get attributed to the wrong
        function (decision report F3). Ownership is therefore recomputed
        once the graph is complete, by intra-procedural reachability that
        never crosses another function's entry. A block no entry reaches
        keeps the nearest-start owner and is marked as such, so a reader can
        tell an established owner from a guess."""
        starts = sorted(self.blocks)
        if not starts:
            return
        entries = set(self.functions)
        succ: dict[int, set[int]] = {a: set() for a in starts}
        for e in self.edges:
            if e.get("type") == "call":
                continue
            try:
                a, t = _hx(e["from"]), _hx(e["to"])
            except (KeyError, ValueError, TypeError):
                continue
            if a in succ and t in succ:
                succ[a].add(t)
        for a in starts:
            ins = self.blocks[a]["instructions"]
            if not ins:
                continue
            last = ins[-1]["mnemonic"]
            if last == "jmp" or last.startswith("ret"):
                continue
            nxt = _hx(self.blocks[a]["end"]) + len(
                ins[-1].get("bytes") or "") // 2
            if nxt in succ:
                succ[a].add(nxt)

        owner: dict[int, int] = {}
        conflicts = 0
        for fva in sorted(entries):
            if fva not in succ:
                continue
            seen: set[int] = set()
            stack = [fva]
            while stack:
                x = stack.pop()
                if x in seen:
                    continue
                seen.add(x)
                for t in succ.get(x, ()):
                    if t in entries and t != fva:
                        continue  # another function's entry: stop here
                    stack.append(t)
            for b in seen:
                if b in owner and owner[b] != fva:
                    conflicts += 1
                else:
                    owner.setdefault(b, fva)

        # What the artifact said before this pass: a block's owner as the
        # function block lists recorded it (first list wins, the same rule
        # the labeller uses). This is what a reader saw, and what the
        # reassignment count must be measured against.
        old: dict[int, int] = {}
        for fva, fn in self.functions.items():
            for bs in fn.get("blocks") or []:
                old.setdefault(_hx(bs), fva)
        for fn in self.functions.values():
            fn["blocks"] = []
        unreached = 0
        orphaned = 0
        for b in starts:
            fva = owner.get(b)
            reachable = fva is not None
            if fva is None:
                fva = self._find_owner(b)
                unreached += 1
            if fva is None:
                orphaned += 1
                continue
            self.functions[fva]["blocks"].append(f"0x{b:x}")
            self._block_fn[b] = fva
        reassigned = sum(1 for b in starts if old.get(b) != self._block_fn.get(b))
        self.ownership = {
            "blocks": len(starts),
            "reassigned": reassigned,
            "reached_by_an_entry": len(owner),
            "unreached_kept_nearest_start": unreached,
            "orphaned": orphaned,
            "conflicts": conflicts,
        }
        if unreached or orphaned or conflicts:
            self.limitations.append(
                f"Function ownership: {len(owner)} of {len(starts)} blocks "
                f"are reachable from a function entry; {unreached} kept the "
                f"nearest-start owner because no entry reaches them, "
                f"{orphaned} belong to no function, and {conflicts} were "
                f"reached from two entries.")
        for fn in self.functions.values():
            fva = _hx(fn["va"])
            blks = fn["blocks"]
            reach = [b for b in blks
                     if owner.get(_hx(b)) == fva]
            ends_open = 0
            for bs in blks:
                ins = self.blocks[_hx(bs)]["instructions"]
                if not ins:
                    continue
                last = ins[-1]["mnemonic"]
                if last != "jmp" and not last.startswith("ret") and not (
                        last in _JCC_NAMES):
                    ends_open += 1
            fn["entry"] = fn["va"]
            fn["entry_block"] = fva in self.blocks
            fn["ownership"] = ("reachable" if len(reach) == len(blks)
                               and blks else "nearest_start")
            fn["completeness"] = {
                "blocks_total": len(blks),
                "blocks_reached_from_entry": len(reach),
                "ends_without_terminator": ends_open,
            }


def recursive_disassemble(data: bytes,
                          extra_roots: Iterable[int] = (),
                          *, seed_from_linear: bool = True,
                          max_seeds: int = 20_000,
                          linear_sweep_cap: int = 1_000_000
                          ) -> dict[str, Any]:
    result = parse_pe(data)
    out: dict[str, Any] = {"parse_status": result.status, "functions": [],
                           "blocks": [], "edges": [], "jump_tables": [],
                           "coverage": {}, "limitations": []}
    if not result.is_pe:
        out["limitations"].append("Not a supported PE; no disassembly attempted.")
        return out

    st = result.structure
    machine = st.get("machine")
    if str(st.get("machine_raw")).lower() not in ("0x14c", "0x8664"):
        out["limitations"].append(
            f"PE machine type is {machine}; only x86 and x64 are "
            "disassembled. No disassembly attempted rather than "
            "decoding it as the wrong architecture.")
        return out
    image = _Image(data, st)
    is64 = bool(st.get("pe32plus"))
    builder = CFGBuilder(image, is64)

    base = image.base
    roots: list[tuple[int, str, bool]] = []
    entry = _hx(st.get("optional_header", {}).get("entry_point_rva"))
    if entry:
        roots.append((base + entry, "entry_point", False))
    for exp in st.get("exports", []):
        roots.append((base + _hx(exp.get("rva")), "export", False))
    # TLS callbacks
    tls_rva = 0
    for i, d in enumerate(st.get("data_directories", [])):
        if d.get("name") == "tls":
            tls_rva = _hx(d.get("rva"))
    if tls_rva:
        raw = image.read(base + tls_rva + (24 if is64 else 12),
                         8 if is64 else 4)
        # TLS directory callback pointer array address
        if raw:
            (cb_array,) = struct.unpack("<Q" if is64 else "<I", raw)
            for i in range(64):
                p = image.read(cb_array + i * (8 if is64 else 4),
                               8 if is64 else 4)
                if not p:
                    break
                (cb,) = struct.unpack("<Q" if is64 else "<I", p)
                if cb == 0:
                    break
                if image.executable(cb):
                    roots.append((cb, "tls_callback", False))
    # x64 exception directory (.pdata): one RUNTIME_FUNCTION per function,
    # written by the compiler, so these are real function starts rather
    # than heuristic seeds.
    pdata = {"present": False, "entries": 0, "rooted": 0}
    if is64:
        for d in st.get("data_directories", []):
            if d.get("name") == "exception" and _hx(d.get("rva")):
                pdata["present"] = True
                rva, size = _hx(d.get("rva")), int(d.get("size") or 0)
                seen_pd: set[int] = set()
                for k in range(min(size // 12, 200_000)):
                    raw = image.read(base + rva + 12 * k, 12)
                    if not raw or len(raw) < 12:
                        break
                    begin, end_, _unw = struct.unpack("<III", raw)
                    pdata["entries"] += 1
                    if begin and begin < end_ and begin not in seen_pd \
                            and image.executable(base + begin):
                        seen_pd.add(begin)
                        roots.append((base + begin, "pdata_function", False))
                pdata["rooted"] = len(seen_pd)
    for r in extra_roots:
        roots.append((r, "analyst_root", False))

    builder.descend(roots)

    # Phase 2: coverage seeding. The linear sweep sees every direct call and
    # frame prologue in the executable sections - including code the
    # recursive descent never reached. Any such candidate not already
    # covered becomes a candidate root, labeled as heuristic. False seeds
    # cost a few mislabeled blocks at worst; they are never presented as
    # guaranteed function boundaries.
    seeding: dict[str, Any] = {"enabled": seed_from_linear}
    if seed_from_linear:
        from .disasm import disassemble_sample
        lin = disassemble_sample(data, max_instructions=linear_sweep_cap)
        cands = {int(f["va"], 16) for f in lin.get("functions", [])
                 if f.get("kind") in ("call_target", "prologue")}
        # Byte-pattern prologue scan: a linear sweep desyncs on zero padding,
        # so also look for the two common frame prologues directly in the
        # section bytes. Same honesty label: heuristic candidate start.
        for r in image.regions:
            if not r["exec"]:
                continue
            buf = r["bytes"]
            for pat in (b"\x55\x48\x8b\xec", b"\x55\x8b\xec"):
                i = buf.find(pat)
                while i >= 0:
                    cands.add(r["va"] + i)
                    i = buf.find(pat, i + 1)
        cands = sorted(cands)
        reached = builder.reached_bytes()
        seeds = [c for c in cands
                 if image.executable(c) and c not in reached]
        if len(seeds) > max_seeds:
            seeding["capped"] = True
            seeds = seeds[:max_seeds]
        seeding.update({
            "linear_candidates": len(cands),
            "seeds_planted": len(seeds),
            "note": "Seeds are linear-sweep call targets and frame "
                    "prologues not reached from declared roots; they are "
                    "heuristic candidate function starts, never guaranteed "
                    "boundaries.",
        })
        builder.descend([(v, "linear_seed", True) for v in seeds])
    out["seeding"] = seeding
    out["pdata_roots"] = pdata

    # Coverage: reached vs unreached bytes per executable region, counted
    # from covered bytes so overlapping blocks never double-count.
    reached: dict[str, int] = {}
    total_exec = 0
    cov = builder.covered_bytes
    for r in image.regions:
        if not r["exec"]:
            continue
        lo, hi = r["va"], r["va"] + len(r["bytes"])
        total_exec += len(r["bytes"])
        reached[r["name"]] = cov.count_in(lo, hi)
    reached_total = sum(reached.values())
    out["coverage"] = {
        "executable_bytes": total_exec,
        "reached_bytes": reached_total,
        "reached_fraction": round(reached_total / total_exec, 4)
        if total_exec else 0.0,
        "per_section": {k: v for k, v in reached.items()},
        "note": "Unreached executable bytes are data, alignment, or code "
                "reachable only through unresolved indirect flows. They are "
                "reported, not guessed.",
    }
    # Ownership: the incremental nearest-start attribution is only a
    # placeholder. Recompute it from reachability now that every block and
    # edge is known, and record what each function actually covers.
    builder._finalize_ownership()
    if len(builder.blocks) >= builder.max_blocks:
        builder.limitations.append(
            f"Block cap reached: descent stopped at max_blocks="
            f"{builder.max_blocks} blocks. Code past this point was not "
            f"analysed.")
    out["functions"] = sorted(builder.functions.values(),
                              key=lambda f: _hx(f["va"]))
    out["blocks"] = [builder.blocks[k] for k in sorted(builder.blocks)]
    out["edges"] = builder.edges
    out["jump_tables"] = builder.jump_tables
    out["ownership"] = builder.ownership
    out["limitations"] = builder.limitations + [
        "Recursive descent follows direct flows and image-resolvable jump "
        "tables; unresolved indirect branches (virtual calls, dynamic jump "
        "tables) are marked 'indirect' and their targets are not guessed.",
    ]
    return out

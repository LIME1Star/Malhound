"""ctypes binding to libmalhoundcore (the C17 PE-parsing core).

The core is the only component that parses raw PE bytes. This module loads
the shared library and returns parsed JSON as Python dicts. Loading rules,
in order: MH_CORE_LIB env var, the packaged layout next to a frozen
executable (core/<name> then <name> beside the exe), then the repo's
core-c/build directory.
"""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
from typing import Any

_STATUS = {0: "ok", 1: "not_pe", 2: "truncated", 3: "unsupported", 4: "out_of_memory"}


def _lib_candidates() -> list[Path]:
    repo = Path(__file__).resolve().parents[2]
    names = ["libmalhoundcore.so", "malhoundcore.dll", "libmalhoundcore.dylib"]
    out: list[Path] = []
    env = os.environ.get("MH_CORE_LIB")
    if env:
        out.append(Path(env))
    # Packaged layout (PyInstaller-frozen sidecar): the dll ships in a
    # core/ directory next to the executable, or beside it.
    import sys
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        for name in names:
            out.append(exe_dir / "core" / name)
        for name in names:
            out.append(exe_dir / name)
        # Linux packages keep the sidecar in /usr/bin and the resources in
        # /usr/lib/<Product>/, so the core ships in that product's core/
        # directory. Only the application's own product directories are
        # searched - never an arbitrary sibling under lib/ - so the loader
        # cannot pick up another package's library. Without this the
        # installed app imports samples and then every analysis job dies
        # with "libmalhoundcore not found".
        lib_root = exe_dir.parent / "lib"
        for product in _PRODUCT_DIRS:
            for name in names:
                out.append(lib_root / product / "core" / name)
    for cfg in ("build", "build/Debug", "build/Release"):
        for name in names:
            out.append(repo / "core-c" / cfg / name)
    return out


def _load() -> ctypes.CDLL:
    errors = []
    for cand in _lib_candidates():
        if cand.exists():
            try:
                lib = ctypes.CDLL(str(cand))
                break
            except OSError as exc:  # pragma: no cover
                errors.append(f"{cand}: {exc}")
    else:
        raise RuntimeError(
            "libmalhoundcore not found. Build it with "
            "`cmake -S core-c -B core-c/build && cmake --build core-c/build`. "
            + "; ".join(errors)
        )
    lib.mh_pe_open.restype = ctypes.c_int
    lib.mh_pe_open.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                               ctypes.POINTER(ctypes.c_void_p)]
    lib.mh_pe_free.argtypes = [ctypes.c_void_p]
    lib.mh_free_string.argtypes = [ctypes.c_void_p]
    lib.mh_pe_structure_json.restype = ctypes.c_void_p
    lib.mh_pe_structure_json.argtypes = [ctypes.c_void_p]
    lib.mh_pe_entropy_json.restype = ctypes.c_void_p
    lib.mh_pe_entropy_json.argtypes = [ctypes.c_void_p]
    lib.mh_pe_anomaly_count.restype = ctypes.c_size_t
    lib.mh_pe_anomaly_count.argtypes = [ctypes.c_void_p]
    return lib


# Product directory names the Linux packages install resources under
# (tauri.conf.json productName, upper and lower case).
_PRODUCT_DIRS = ("MALHOUND", "malhound")

_LIB: ctypes.CDLL | None = None


def lib() -> ctypes.CDLL:
    global _LIB
    if _LIB is None:
        _LIB = _load()
    return _LIB


class CoreResult:
    """One parsed sample: parse status plus the structure document."""

    def __init__(self, status: int, structure: dict[str, Any]):
        self.status_code = status
        self.status = _STATUS.get(status, f"unknown_{status}")
        self.structure = structure

    @property
    def is_pe(self) -> bool:
        return self.status_code == 0


def _read_json(ptr: int) -> dict[str, Any]:
    if not ptr:
        return {}
    try:
        raw = ctypes.cast(ptr, ctypes.c_char_p).value
        return json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
    finally:
        lib().mh_free_string(ptr)


def parse_pe(data: bytes) -> CoreResult:
    """Parse a PE image in memory. Always returns; malformed input yields a
    non-ok status and partial structure with anomalies, never an exception."""
    handle = ctypes.c_void_p()
    status = lib().mh_pe_open(data, len(data), ctypes.byref(handle))
    if not handle:
        return CoreResult(4, {})
    try:
        structure = _read_json(lib().mh_pe_structure_json(handle))
        entropy = _read_json(lib().mh_pe_entropy_json(handle))
        if entropy:
            structure["entropy_detail"] = entropy
    finally:
        lib().mh_pe_free(handle)
    return CoreResult(status, structure)

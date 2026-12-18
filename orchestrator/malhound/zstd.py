"""zstd decompression through the system libzstd, with no new dependency.

Debian 12 and Ubuntu 22.04 onward build .deb members with zstd
(control.tar.zst, data.tar.zst), so a modern package could be listed but
never opened: the whole point of reading a .deb is its control file and
install scripts. The Python standard library here has no zstd, so this
module calls libzstd directly through ctypes. libzstd is present wherever
dpkg is (dpkg depends on it); when it is missing, the caller keeps the old
honest "not analysed" limitation instead of failing the run.

Streaming is used rather than the one-shot call so a frame that does not
declare its content size still decodes, and so the output cap is enforced
while decompressing (a decompression bomb is stopped mid-stream instead of
after allocating it).
"""
from __future__ import annotations

import ctypes
import ctypes.util


class ZstdUnavailable(RuntimeError):
    """libzstd could not be loaded on this system."""


class ZstdError(RuntimeError):
    """libzstd rejected the stream, or it ended before the frame did."""


class ZstdTooLarge(RuntimeError):
    """Decompressed output passed the caller's cap."""


class _InBuf(ctypes.Structure):
    _fields_ = [("src", ctypes.c_void_p),
                ("size", ctypes.c_size_t),
                ("pos", ctypes.c_size_t)]


class _OutBuf(ctypes.Structure):
    _fields_ = [("dst", ctypes.c_void_p),
                ("size", ctypes.c_size_t),
                ("pos", ctypes.c_size_t)]


_LIB: ctypes.CDLL | None = None
_LIB_TRIED = False


def _lib() -> ctypes.CDLL:
    global _LIB, _LIB_TRIED
    if _LIB is not None:
        return _LIB
    if _LIB_TRIED:
        raise ZstdUnavailable("libzstd could not be loaded")
    _LIB_TRIED = True
    candidates = ["libzstd.so.1", "libzstd.so", "libzstd.1.dylib",
                  "libzstd.dylib", "zstd.dll"]
    found = ctypes.util.find_library("zstd")
    if found:
        candidates.append(found)
    for name in candidates:
        try:
            lib = ctypes.CDLL(name)
        except OSError:
            continue
        lib.ZSTD_createDStream.restype = ctypes.c_void_p
        lib.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
        lib.ZSTD_initDStream.argtypes = [ctypes.c_void_p]
        lib.ZSTD_initDStream.restype = ctypes.c_size_t
        lib.ZSTD_decompressStream.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(_OutBuf), ctypes.POINTER(_InBuf)]
        lib.ZSTD_decompressStream.restype = ctypes.c_size_t
        lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
        lib.ZSTD_isError.restype = ctypes.c_uint
        lib.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
        lib.ZSTD_getErrorName.restype = ctypes.c_char_p
        _LIB = lib
        return lib
    raise ZstdUnavailable("libzstd could not be loaded")


def available() -> bool:
    try:
        _lib()
        return True
    except ZstdUnavailable:
        return False


def decompress(data: bytes, max_size: int, chunk: int = 1 << 20) -> bytes:
    """Decompress one or more concatenated zstd frames.

    Raises ZstdTooLarge as soon as the output passes max_size, ZstdError on
    a corrupt or truncated stream, ZstdUnavailable when libzstd is missing.
    """
    if max_size <= 0:
        raise ValueError("max_size must be positive")
    lib = _lib()
    ds = lib.ZSTD_createDStream()
    if not ds:
        raise ZstdError("ZSTD_createDStream failed")
    try:
        rc = lib.ZSTD_initDStream(ds)
        if lib.ZSTD_isError(rc):
            raise ZstdError(lib.ZSTD_getErrorName(rc).decode("latin-1"))
        src = ctypes.create_string_buffer(bytes(data), len(data))
        inb = _InBuf(ctypes.cast(src, ctypes.c_void_p), len(data), 0)
        out: list[bytes] = []
        total = 0
        while True:
            buf = ctypes.create_string_buffer(chunk)
            outb = _OutBuf(ctypes.cast(buf, ctypes.c_void_p), chunk, 0)
            hint = lib.ZSTD_decompressStream(ds, ctypes.byref(outb),
                                             ctypes.byref(inb))
            if lib.ZSTD_isError(hint):
                raise ZstdError(lib.ZSTD_getErrorName(hint).decode("latin-1"))
            if outb.pos:
                total += outb.pos
                if total > max_size:
                    raise ZstdTooLarge(
                        f"decompressed size over {max_size} bytes")
                out.append(buf.raw[:outb.pos])
            if hint == 0:  # this frame is complete
                if inb.pos >= inb.size:
                    break
                continue  # another concatenated frame follows
            if inb.pos >= inb.size and not outb.pos:
                raise ZstdError("stream ended before the frame completed")
        return b"".join(out)
    finally:
        lib.ZSTD_freeDStream(ds)

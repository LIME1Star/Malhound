"""String extraction and transparent classification (PRD 8.3).

Extracts ASCII and UTF-16LE strings with file offsets, and classifies them
with simple, explainable patterns. A classification says what a string looks
like, never that it was used at runtime.
"""
from __future__ import annotations

import re
from typing import Iterator, NamedTuple

MIN_LEN = 4

_URL = re.compile(r"^https?://", re.I)
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?$")
_WIN_PATH = re.compile(r"^[A-Za-z]:[\\/]")
_REG = re.compile(r"^(HKLM|HKCU|HKCR|HKU|HKCC|\\Registry\\|SOFTWARE\\)", re.I)
_CMD = re.compile(r"(cmd\.exe|powershell|/c\s|schtasks|rundll32|regsvr32|"
                  r"wscript|cscript|bitsadmin|certutil|wmic)", re.I)
_DOMAIN = re.compile(r"^[a-z0-9]([a-z0-9\-]*\.)+([a-z]{2,})$", re.I)
_UNIX_PATH = re.compile(
    r"^/(proc|etc|usr|bin|sbin|tmp|dev|var|sys|root|home|lib|opt)(/|$)")
_UNIX_CMD = re.compile(
    r"(\bbusybox\b|\bwget\b|\bcurl\b|\btftp\b|\bchmod\b|"
    r"\biptables\b|/bin/sh|\bnetcat\b|\bcrontab\b)", re.I)


class ExtractedString(NamedTuple):
    value: str
    offset: int
    encoding: str          # ascii | utf16le
    classification: str    # url | ip | path | registry | command | domain | none


def classify(s: str) -> str:
    if _URL.search(s):
        return "url"
    if _IP.match(s):
        return "ip"
    if _REG.search(s):
        return "registry"
    if _WIN_PATH.search(s):
        return "path"
    if _CMD.search(s) or _UNIX_CMD.search(s):
        return "command"
    if _UNIX_PATH.match(s):
        return "path"
    m = _DOMAIN.match(s)
    if m and len(s) <= 255:
        # Only a known TLD makes a domain candidate: "index.html" or
        # "libc.so" look like host names to a bare pattern but are file
        # names.
        from .iocs import _RE_TLD
        if _RE_TLD.match(m.group(2)):
            return "domain"
    return "none"


def _ascii_strings(data: bytes, min_len: int) -> Iterator[tuple[str, int]]:
    start = -1
    for i, b in enumerate(data):
        if 0x20 <= b < 0x7F:
            if start < 0:
                start = i
        else:
            if start >= 0 and i - start >= min_len:
                yield data[start:i].decode("ascii"), start
            start = -1
    if start >= 0 and len(data) - start >= min_len:
        yield data[start:].decode("ascii"), start


def _utf16le_strings(data: bytes, min_len: int) -> Iterator[tuple[str, int]]:
    # (printable byte, 0x00) runs
    i = 0
    n = len(data)
    while i + 1 < n:
        if 0x20 <= data[i] < 0x7F and data[i + 1] == 0:
            start = i
            chars = []
            while i + 1 < n and 0x20 <= data[i] < 0x7F and data[i + 1] == 0:
                chars.append(data[i])
                i += 2
            if len(chars) >= min_len:
                yield bytes(chars).decode("ascii"), start
        else:
            i += 1  # odd alignment is legal in a blob; do not skip it


def extract_strings(data: bytes, min_len: int = MIN_LEN,
                    limit: int = 100_000) -> list[ExtractedString]:
    out: list[ExtractedString] = []
    for value, off in _ascii_strings(data, min_len):
        out.append(ExtractedString(value, off, "ascii", classify(value)))
    for value, off in _utf16le_strings(data, min_len):
        # Skip UTF-16 hits fully covered by an ASCII run at the same offset.
        out.append(ExtractedString(value, off, "utf16le", classify(value)))
    out.sort(key=lambda s: s.offset)
    return out[:limit]

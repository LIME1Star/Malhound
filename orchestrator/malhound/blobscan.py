"""Embedded-blob detection and static trial decryption.

Two honest, bounded steps:

1. Windowed entropy finds high-entropy regions INSIDE a section (a whole
   section average hides a small encrypted blob in a large .rdata). Short
   byte runs next to a region are listed as key candidates. Both are
   indicators: compressed or random data looks the same.

2. Trial decryption: for each region and nearby key candidate, try RC4,
   repeating-key XOR and their two-step combinations. A result is accepted
   only if the output stops looking random AND looks like something known
   (x86/x64 shellcode stub, PE, or mostly text). The result is labeled
   "recovered by trial decryption (static)": the loader's real key handling
   was not traced and nothing was executed. Decrypted bytes are never
   written to the report; only a hash, a size and extracted indicators.
"""
from __future__ import annotations

import hashlib
import math
import re
from typing import Any

WINDOW = 256
STEP = 64
HIGH = 7.0            # bits per byte; random 256-byte windows score ~7.2
MIN_REGION = 512      # bytes; shorter runs are noise
MAX_REGIONS = 16
MAX_BLOB = 1 << 20    # trial decryption cap per region
KEY_LENS = (16, 24, 32)
KEY_GAP = 64          # bytes between a key candidate and the region


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    n = len(b)
    cnt = [0] * 256
    for x in b:
        cnt[x] += 1
    return -sum(c / n * math.log2(c / n) for c in cnt if c)


def high_entropy_regions(data: bytes, spans: list[tuple[str, int, int]]
                         ) -> list[dict[str, Any]]:
    """spans: (section name, raw offset, raw size). Returns regions of
    >= MIN_REGION bytes whose 256-byte windows all score >= HIGH."""
    out: list[dict[str, Any]] = []
    for name, off, size in spans:
        seg = data[off:off + size]
        start = None
        last_end = 0
        i = 0
        while i + WINDOW <= len(seg):
            hot = entropy(seg[i:i + WINDOW]) >= HIGH
            if hot and start is None:
                start = i
            if hot:
                last_end = i + WINDOW
            if not hot and start is not None:
                _close(out, name, off, seg, start, last_end)
                start = None
            i += STEP
        if start is not None:
            _close(out, name, off, seg, start, last_end)
    return out[:MAX_REGIONS]


def _random_like(chunk: bytes) -> bool:
    # 32 random bytes hold ~30 distinct values; strings, code and padding
    # hold far fewer. Cheap edge test for refining window-scan boundaries.
    return len(set(chunk)) >= 27


def _close(out, name, off, seg, start, end):
    # The 256-byte window scan overshoots a region's edges by up to ~190
    # bytes. Pull each edge in until a 32-byte chunk looks random again,
    # then drop trailing zero padding. A genuine final 0x00 byte is
    # indistinguishable from padding, so size/hash can be 1-7 bytes short.
    end = min(end, len(seg))
    while end - start >= 32 and not _random_like(seg[start:start + 32]):
        start += 1
    while end - start >= 32 and not _random_like(seg[end - 32:end]):
        end -= 1
    blob = seg[start:end].rstrip(b"\x00")
    if len(blob) >= MIN_REGION:
        out.append({"section": name, "offset": off + start,
                    "size": len(blob), "entropy": round(entropy(blob), 3),
                    "sha256": hashlib.sha256(blob).hexdigest()})


def key_candidates(data: bytes, region: dict[str, Any]) -> list[dict[str, Any]]:
    """Runs of 16/24/32 bytes near either edge of the region. The window
    scan is coarse (edges can be off by up to ~128 bytes and may swallow a
    key sitting right against the blob), so candidates are taken within
    KEY_GAP bytes on both sides of each edge. For each one the blob is
    re-cut to start where a leading key ends, or stop where a trailing key
    starts. A candidate is a guess to try, not a finding."""
    o, n = region["offset"], region["size"]
    end = o + n
    out = []
    for klen in KEY_LENS:
        for side, edge in (("before", o), ("after", end)):
            lo = max(0, edge - KEY_GAP - klen)
            hi = min(len(data) - klen, edge + KEY_GAP)
            for p in range(lo, hi + 1):
                k = data[p:p + klen]
                if len(set(k)) < klen * 0.6:
                    continue
                if side == "before":
                    cost = abs(p + klen - edge)
                    cut = (p + klen, end)
                else:
                    cost = abs(p - edge)
                    cut = (o, p)
                if cut[1] - cut[0] < MIN_REGION // 2:
                    continue
                out.append({"offset": p, "len": klen, "side": side,
                            "distance": cost, "blob": cut})
    out.sort(key=lambda c: (c["distance"], -c["len"]))
    seen, res = set(), []
    for c in out:
        key = (c["offset"], c["len"], c["side"])
        if key not in seen:
            seen.add(key)
            res.append(c)
    return res


def rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for n, b in enumerate(data):
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out[n] = b ^ s[(s[i] + s[j]) & 255]
    return bytes(out)


def xor_rep(key: bytes, data: bytes) -> bytes:
    k = len(key)
    return bytes(b ^ key[i % k] for i, b in enumerate(data))


SCHEMES = {
    "RC4": lambda k, d: rc4(k, d),
    "XOR(repeating key)": lambda k, d: xor_rep(k, d),
    "RC4 then XOR": lambda k, d: xor_rep(k, rc4(k, d)),
    "XOR then RC4": lambda k, d: rc4(k, xor_rep(k, d)),
}

_SC_STUBS = [  # (label, prefix bytes)
    ("x64 shellcode stub (cld; and rsp,-16)", bytes.fromhex("fc4883e4f0")),
    ("x86 shellcode stub (cld; call)", bytes.fromhex("fce8")),
    ("x64 shellcode stub (cld; call)", bytes.fromhex("fc4881e4f0ffffff")),
    ("PE image (MZ)", b"MZ"),
]


def _prefix_ok(p: bytes) -> bool:
    if len(p) < 16:
        return False
    if any(p.startswith(pre) for _, pre in _SC_STUBS):
        return True
    printable = sum(1 for b in p if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(p) > 0.92


def looks_decrypted(out: bytes) -> str | None:
    """Return why the output looks meaningful, or None. Deliberately
    strict: entropy must drop clearly AND a known structure must appear."""
    if entropy(out[:4096]) > 7.2 and len(out) > 256:
        return None  # still looks random
    for label, pre in _SC_STUBS:
        if out.startswith(pre):
            return label
    if out.startswith(b"MZ") and b"PE\0\0" in out[:1024]:
        return "PE image (MZ + PE header)"
    printable = sum(1 for b in out if 32 <= b < 127 or b in (9, 10, 13))
    if len(out) >= 32 and printable / len(out) > 0.92:
        return "mostly printable text"
    return None


def _ror13_hash(name: str, module: str) -> int:
    """ROR-13 hash of module and function name, in the variant used by the
    stager found in practice: the running value starts at 0x26ddc051, the
    upper-cased UTF-16 module name is folded in without a terminator, then
    the ASCII function name including its NUL. Verified against a real
    stager only; other hash variants will simply not match."""
    M = 0xFFFFFFFF
    ror = lambda v, n: ((v >> n) | (v << (32 - n))) & M
    h = 0x26DDC051
    for ch in module.upper().encode("utf-16le"):
        h = (ror(h, 13) + ch) & M
    for ch in name.encode() + b"\0":
        h = (ror(h, 13) + ch) & M
    return h


_API_TABLE = {
    "kernel32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualAlloc",
                     "VirtualProtect", "CreateThread", "Sleep", "ExitProcess",
                     "ExitThread", "WaitForSingleObject", "CreateProcessA",
                     "WinExec", "GetLastError", "CloseHandle"],
    "wininet.dll": ["InternetOpenA", "InternetConnectA", "HttpOpenRequestA",
                    "HttpSendRequestA", "InternetReadFile",
                    "InternetSetOptionA", "InternetOpenUrlA",
                    "InternetCloseHandle"],
    "ws2_32.dll": ["WSAStartup", "WSASocketA", "connect", "send", "recv",
                   "closesocket", "bind", "listen", "accept"],
    "winhttp.dll": ["WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest",
                    "WinHttpSendRequest", "WinHttpReceiveResponse"],
    "advapi32.dll": ["CryptAcquireContextA"],
    "urlmon.dll": ["URLDownloadToFileA"],
}


def api_hash_table() -> dict[int, str]:
    t = {}
    for mod, fns in _API_TABLE.items():
        for fn in fns:
            t[_ror13_hash(fn, mod)] = f"{mod}!{fn}"
    return t


_ASCII = re.compile(rb"[\x20-\x7e]{6,}")


_INET_SECURE = 0x00800000
_INET_IGNORE_CERT = 0x00003000     # CN invalid | date invalid


def parse_http_stager(out: bytes, hashes: list[dict[str, Any]],
                      strings: list[str], ips: list[str]) -> dict[str, Any] | None:
    """Read connection settings from a wininet stager by instruction
    pattern (Metasploit reverse_http(s) x64 layout). Pattern-based: each
    value says where it was read; anything not found is left out, never
    guessed. Returns None when the payload is not an HTTP stager."""
    at = {h["api"].split("!")[-1]: h["offset"] for h in hashes}
    if "InternetConnectA" not in at or "HttpOpenRequestA" not in at:
        return None
    res: dict[str, Any] = {"read_from": "instruction patterns in the "
                           "decrypted stub (static, not executed)"}
    if ips:
        res["host"] = ips[0]
    ua = next((x for x in strings if x.startswith("Mozilla/")), None)
    if ua:
        res["user_agent"] = ua
    uri = next((x for x in strings if x.startswith("/") and len(x) >= 20), None)
    if uri:
        res["uri"] = uri
        res["uri_length"] = len(uri)
    # InternetConnectA(hInet, host, port, ...): port is `mov r8, imm32`
    # (49 C7 C0 imm32) shortly before the hash call.
    o = at["InternetConnectA"]
    m = out[max(0, o - 24):o]
    mm = re.search(rb"\x49\xc7\xc0(....)", m, re.S)
    if mm:
        res["port"] = int.from_bytes(mm.group(1), "little")
    # HttpOpenRequestA flags: `movabs rax, imm64` (48 B8) before its hash.
    o = at["HttpOpenRequestA"]
    m = out[max(0, o - 40):o]
    mm = re.search(rb"\x48\xb8(........)", m, re.S)
    if mm:
        fl = int.from_bytes(mm.group(1), "little")
        res["request_flags"] = f"0x{fl:08x}"
        res["https"] = bool(fl & _INET_SECURE)
        res["ignore_cert_errors"] = (fl & _INET_IGNORE_CERT) == _INET_IGNORE_CERT
    # Retry count: `push imm8; pop rdi` between HttpOpenRequestA and
    # InternetSetOptionA. Delay: `mov rcx, imm32` before the Sleep hash.
    end = at.get("InternetSetOptionA", o + 60)
    mm = re.search(rb"\x6a(.)\x5f", out[o:end], re.S)
    if mm:
        res["retry_count"] = mm.group(1)[0]
    if "Sleep" in at:
        so = at["Sleep"]
        mm = re.search(rb"\x48\xc7\xc1(....)", out[max(0, so - 16):so], re.S)
        if mm:
            res["retry_delay_ms"] = int.from_bytes(mm.group(1), "little")
    return res


def analyze_payload(out: bytes) -> dict[str, Any]:
    """Static facts about a decrypted payload. No emulation, no execution."""
    table = api_hash_table()
    hashes = []
    for m in re.finditer(rb"\x41\xba(....)", out, re.S):      # mov r10d, imm32
        v = int.from_bytes(m.group(1), "little")
        if v in table:
            hashes.append({"offset": m.start(), "hash": f"0x{v:08x}",
                           "api": table[v]})
    strings = [s.decode() for s in _ASCII.findall(out)]
    ips = sorted({s for s in strings if re.fullmatch(
        r"\d{1,3}(\.\d{1,3}){3}", s)})
    stager = parse_http_stager(out, hashes, strings, ips)
    return {
        "size": len(out),
        "sha256": hashlib.sha256(out).hexdigest(),
        "api_hash_resolutions": hashes,
        "strings": strings[:40],
        "ipv4": ips,
        "stager": stager,
    }


def trial_decrypt(data: bytes, region: dict[str, Any],
                  max_keys: int = 400) -> dict[str, Any] | None:
    if region["size"] > MAX_BLOB:
        return None
    for kc in key_candidates(data, region)[:max_keys]:
        key = data[kc["offset"]:kc["offset"] + kc["len"]]
        bs, be = kc["blob"]
        # Trailing zeros are alignment padding, not ciphertext.
        blob = data[bs:be].rstrip(b"\x00")
        for name, fn in SCHEMES.items():
            # All four schemes are stream-like, so the first bytes decrypt
            # the same way as in a full run: screen on a 64-byte prefix
            # before paying for the whole region.
            if not _prefix_ok(fn(key, blob[:64])):
                continue
            out = fn(key, blob)
            why = looks_decrypted(out)
            if why:
                return {
                    "method": name, "key_offset": kc["offset"],
                    "key_len": kc["len"], "key_side": kc["side"],
                    "key_sha256": hashlib.sha256(key).hexdigest(),
                    "blob_offset": bs, "blob_size": len(blob),
                    "reason": why,
                    "label": "recovered by trial decryption (static): the "
                             "loader's own key handling was not traced "
                             "and nothing was executed",
                    "payload": analyze_payload(out),
                }
    return None

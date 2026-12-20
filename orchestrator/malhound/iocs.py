"""IOC extraction from extracted strings.

Regex and charset matching over string values; every IOC keeps the name
of the file it was seen in. A candidate that fails validation (bad IPv4
octet, unknown TLD) is dropped rather than downgraded to a weaker kind.
Nothing here executes anything.

Repeating atoms are bounded, so a hostile near-miss string cannot go
quadratic; a string over the input cap is scanned to the cap and the
truncation is recorded in `filtered`.
"""
from __future__ import annotations

import re
from collections import defaultdict

# TLD allowlist for domain candidates. Strings like "kernel32.dll" or
# "msvcrt.exe" must NOT become domains, so only known-bad-reputation-relevant
# and common generic/cc TLDs count.
_TLDS = (
    "com|net|org|info|biz|onion|ru|cn|su|io|co|cc|me|tv|ws|tk|ml|ga|cf|gq|"
    "top|xyz|site|online|win|bid|club|stream|download|link|click|webcam|"
    "date|faith|loan|men|party|racing|review|science|trade|accountant|"
    "uk|de|fr|jp|kr|br|in|ir|vn|ua|pl|it|es|nl|se|no|fi|ch|at|be|cz|sk|"
    "pro|name|mobi|asia|cat|tel|xxx|app|dev|cloud|live|news|store|tech"
)
_RE_TLD = re.compile(r"^(?:" + _TLDS + r")$", re.IGNORECASE)
_RE_URL = re.compile(r"https?://[^\s\"'<>\)\]]+", re.IGNORECASE)
_RE_ONION = re.compile(r"\b[a-z2-7]{16}(?:[a-z2-7]{40})?\.onion\b")
_RE_IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
_RE_BTC = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
# Bounded quantifiers only (MH1-STA-001): every repeating atom has an
# upper bound, so a hostile near-miss string costs O(bound) per start
# position and extraction stays linear in input size. The previous
# unbounded email/domain patterns were quadratic (X-6: 40 KB -> 13.8 s,
# 80 KB -> 54 s). Bounds follow RFC limits (local part 64, label 63,
# label count 8): an overlong candidate is not an IOC worth reporting.
_RE_EMAIL = re.compile(
    r"\b[a-zA-Z0-9._%+-]{1,64}@"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.){1,8}"
    r"[a-zA-Z]{2,24}\b")
_RE_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.){1,8}"
    r"([a-zA-Z]{2,20})\b")

# Input budgets (MH1-STA-001, section 12.2): a string longer than this
# is scanned only up to the cap, and the scan stops at the total cap.
# Overlong single strings are attacker-controlled cost, not indicators;
# every truncation is recorded in `filtered`, never silent.
MAX_STRING_CHARS = 1 << 20   # 1 MiB per string
MAX_TOTAL_CHARS = 64 << 20   # 64 MiB across all strings
_RE_WINPATH = re.compile(
    r"(?:[A-Za-z]:\\|%[A-Za-z_]+%\\)"
    r"[^\x00-\x1f\s\"<>|?*]{2,120}")
_RE_FILENAME = re.compile(
    r"\b[\w][\w.()\[\]{}@!$'+-]{0,80}?"
    r"\.(?:exe|dll|sys|drv|bat|cmd|scr|com|dat|tmp|bin|zip|cab|ps1|vbs|js|"
    r"wsf|hta|lnk|inf|reg|pky|dky|res|wnry)\b", re.IGNORECASE)

_URL_TRAIL = ".,;:!?'\")]}>"

# Domains that are documentation/reserved or near-universal compiler noise;
# reporting them as network IOCs would be fabrication by regex.
_DOMAIN_DENY = {
    "example.com", "example.org", "example.net",
}


def _valid_ipv4(m: re.Match, filtered: list | None = None) -> str | None:
    octets = [int(g) for g in m.groups()]
    if any(o > 255 for o in octets):
        return None
    value = ".".join(str(o) for o in octets)
    # struct-version strings (1.2.3.4 patterns in version resources) are
    # ambiguous; keep them but the caller sees the raw value. Drop the two
    # wildcard/broadcast sentinels - they carry no targeting information.
    if value in {"0.0.0.0", "255.255.255.255"}:
        if filtered is not None:
            filtered.append({"category": "ipv4", "value": value,
                             "reason": "wildcard/broadcast sentinel"})
        return None
    if octets[0] == 127 and filtered is not None:
        # Opt-in: static strings only. Runtime callers keep loopback,
        # where a connection to it is an observed event, not noise.
        filtered.append({"category": "ipv4", "value": value,
                         "reason": "loopback address (static string)"})
        return None
    return value


def extract_iocs(strings: list[str],
                 filtered: list | None = None) -> dict[str, list[str]]:
    """Return {category: sorted unique values} found in the strings.

    Noise (loopback, wildcard/broadcast) is not an indicator. When a
    `filtered` list is passed, every dropped value is appended with its
    reason so nothing is silently discarded."""
    found: dict[str, set[str]] = defaultdict(set)
    scanned = 0
    for s in strings:
        if scanned >= MAX_TOTAL_CHARS:
            if filtered is not None:
                filtered.append({
                    "category": "input", "value": "",
                    "reason": f"IOC scan stopped at the total input cap "
                              f"({MAX_TOTAL_CHARS} chars); remaining "
                              f"strings were not scanned"})
            break
        if len(s) > MAX_STRING_CHARS:
            if filtered is not None:
                filtered.append({
                    "category": "input", "value": s[:64],
                    "reason": f"string truncated to the per-string IOC "
                              f"scan cap ({MAX_STRING_CHARS} chars); "
                              f"the remainder was not scanned"})
            s = s[:MAX_STRING_CHARS]
        scanned += len(s)
        for m in _RE_URL.finditer(s):
            found["urls"].add(m.group(0).rstrip(_URL_TRAIL))
        for m in _RE_ONION.finditer(s):
            found["onions"].add(m.group(0))
        for m in _RE_IPV4.finditer(s):
            v = _valid_ipv4(m, filtered)
            if v:
                found["ipv4"].add(v)
        for m in _RE_BTC.finditer(s):
            found["btc_wallets"].add(m.group(0))
        for m in _RE_EMAIL.finditer(s):
            found["emails"].add(m.group(0))
        for m in _RE_WINPATH.finditer(s):
            found["paths"].add(m.group(0).rstrip("\\"))
        for m in _RE_FILENAME.finditer(s):
            found["filenames"].add(m.group(0))
        for m in _RE_DOMAIN.finditer(s):
            if _RE_TLD.match(m.group(1)):
                d = m.group(0).lower().rstrip(".")
                if d not in _DOMAIN_DENY and not d.endswith(".onion"):
                    found["domains"].add(d)
    _drop_toolchain_noise(found, filtered)
    return {k: sorted(v) for k, v in sorted(found.items())}


# Compiler/runtime boilerplate that ships in every binary built with the
# toolchain (libgcc's "report bugs" text). Not infrastructure of the sample.
_TOOLCHAIN_DOMAINS = {"gcc.gnu.org"}
_TOOLCHAIN_URL = re.compile(r"^https?://gcc\.gnu\.org/bugs/?$", re.I)


def _drop_toolchain_noise(found: dict[str, set[str]],
                          filtered: list | None) -> None:
    for cat, bad in (
            ("urls", {u for u in found.get("urls", ())
                      if _TOOLCHAIN_URL.match(u)}),
            ("domains", found.get("domains", set()) & _TOOLCHAIN_DOMAINS)):
        for v in sorted(bad):
            found[cat].discard(v)
            if filtered is not None:
                filtered.append({
                    "category": cat, "value": v,
                    "reason": "compiler/runtime boilerplate (GCC bug-report "
                              "text), not sample infrastructure"})


# --- 0.6.0 noise filters (measured on benign PuTTY / distlib / setuptools
# executables; see docs/ACCURACY-BASELINE.md). Each dropped value is
# logged in `filtered` with its reason, never silently discarded. Every
# rule is narrow: a value that is not clearly one of these classes stays.

# XML namespace identifiers: strings in app manifests, not network targets.
_XML_NS_HOSTS = {"schemas.microsoft.com", "www.w3.org", "schemas.xmlsoap.org",
                 "schemas.openxmlformats.org", "ns.adobe.com"}
# Namespaces for registered SSH algorithm/extension names, e.g.
# "aes256-gcm@openssh.com". They look like e-mail addresses but are
# protocol identifiers (IANA "Secure Shell (SSH) Protocol Parameters").
_SSH_NAME_DOMAINS = {"openssh.com", "ssh.com", "libssh.org", "lysator.liu.se"}
_VERSION_KEYS = re.compile(
    r"^(File|Product|Assembly)\s?Version$|^Comments$|^OriginalFilename$",
    re.I)
_MANIFEST_VERSION = re.compile(r"version\s*=\s*[\"']", re.I)


def _in_ranges(off: int, ranges) -> bool:
    return any(a <= off < b for a, b in ranges)


def filter_known_noise(found: dict[str, list[str]], strings,
                       cert_range: tuple[int, int] | None,
                       filtered: list | None) -> dict[str, list[str]]:
    """Remove indicator candidates that are clearly structural noise.

    `strings` are objects with .value and .offset. Classes handled:
      * values seen ONLY inside the Authenticode certificate table
        (CRL/OCSP/policy URLs, issuer domains): certificate metadata, not
        sample infrastructure
      * XML namespace URLs/domains (schemas.microsoft.com ...)
      * SSH algorithm names that look like e-mail addresses
      * dotted quads that are version numbers (value of a FileVersion /
        ProductVersion key, or inside a manifest version="..." attribute)
    """
    def drop(cat: str, value: str, reason: str) -> None:
        if value in found.get(cat, []):
            found[cat] = [v for v in found[cat] if v != value]
            if filtered is not None:
                filtered.append({"category": cat, "value": value,
                                 "reason": reason})

    ordered = sorted(strings, key=lambda s: s.offset)
    # 1) certificate-only values
    if cert_range:
        inside = [s.value for s in ordered
                  if cert_range[0] <= s.offset < cert_range[1]]
        outside = [s.value for s in ordered
                   if not (cert_range[0] <= s.offset < cert_range[1])]
        in_found = extract_iocs(inside)
        out_found = extract_iocs(outside)
        for cat, vals in in_found.items():
            seen_out = set(out_found.get(cat, []))
            for v in vals:
                if v not in seen_out:
                    drop(cat, v, "found only inside the Authenticode "
                                 "certificate table (certificate metadata, "
                                 "not sample infrastructure)")
    # 2) XML namespaces
    for u in list(found.get("urls", [])):
        host = re.sub(r"^https?://", "", u, flags=re.I).split("/")[0].lower()
        if host in _XML_NS_HOSTS:
            drop("urls", u, "XML namespace identifier, not a network target")
    for d in list(found.get("domains", [])):
        if d.lower() in _XML_NS_HOSTS:
            drop("domains", d, "XML namespace host, not a network target")
    for f in list(found.get("filenames", [])):
        if f.lower() in _XML_NS_HOSTS:
            drop("filenames", f, "XML namespace host, not a file name")
    # 3) SSH algorithm names
    for e in list(found.get("emails", [])):
        local, _, dom = e.partition("@")
        if dom.lower() in _SSH_NAME_DOMAINS:
            drop("emails", e, "registered SSH algorithm/extension name, "
                              "not an e-mail address")
            for f in list(found.get("filenames", [])):
                if f == e or f.startswith(local + "@"):
                    drop("filenames", f, "part of an SSH algorithm name")
    # 4) version numbers
    def _is_ver(i: int) -> bool:
        t = ordered[i]
        prev = ordered[i - 1].value if i else ""
        return bool(_VERSION_KEYS.match(prev.strip())) or bool(
            _MANIFEST_VERSION.search(t.value))
    ver_idx = {i for i, t in enumerate(ordered)
               if _RE_IPV4.search(t.value) and _is_ver(i)}
    for i in sorted(ver_idx):
        for m in _RE_IPV4.finditer(ordered[i].value):
            v = _valid_ipv4(m)
            if not v:
                continue
            elsewhere = any(j not in ver_idx and v in t.value
                            for j, t in enumerate(ordered)
                            if _RE_IPV4.search(t.value))
            if not elsewhere:
                drop("ipv4", v, "version number (FileVersion/ProductVersion "
                                "value or manifest version attribute), not "
                                "an address")
    # 5) SSH namespace domains left over from the algorithm names, and
    # RFC 2606 reserved names (documentation placeholders)
    all_vals = {t.value for t in ordered}
    for d in list(found.get("domains", [])):
        dl = d.lower()
        if dl in _SSH_NAME_DOMAINS and dl not in all_vals:
            drop("domains", d, "namespace of SSH algorithm names")
        elif re.search(r"(^|\.)example\.(com|org|net)$|\.(invalid|test|"
                       r"localhost)$", dl):
            drop("domains", d, "reserved documentation name (RFC 2606)")
    for f in list(found.get("filenames", [])):
        fl = f.lower()
        if fl in _SSH_NAME_DOMAINS and fl not in all_vals:
            drop("filenames", f, "namespace of SSH algorithm names")
        elif re.search(r"(^|\.)example\.(com|org|net)$", fl):
            drop("filenames", f, "reserved documentation name (RFC 2606)")
    return found


# Names of tools a sample looks for (debuggers, VM guest services, network
# and PE tools). They are what the sample searches for, not files it drops.
ANALYSIS_TOOL_NAMES = re.compile(
    r"^(x64dbg|x32dbg|ollydbg|idaq?(64)?|wireshark|procmon(64)?|procexp(64)?|"
    r"processhacker|systeminformer|pestudio|pe-bear|die|peid|lordpe|importrec|"
    r"regshot|apimonitor|fiddler|dnspy|scylla|cff explorer|windbg|"
    r"immunitydebugger|vboxservice|vboxtray|vmwaretray|vmwareuser|vmtoolsd|"
    r"evmtoolsd|vmacthlp|qemu-ga|prl_tools|httpdebugger|tcpview|"
    r"autoruns(64)?)(\.exe)?$", re.I)


def split_analysis_tool_names(iocs: dict[str, list[str]],
                              filtered: list | None = None,
                              min_cluster: int = 5) -> list[str]:
    """Move a cluster (>= min_cluster) of analysis-tool names out of the
    filename IOCs and return them. Fewer than min_cluster stay filenames.
    The names stay reported, in their own list, never discarded."""
    names = [f for f in iocs.get("filenames", [])
             if ANALYSIS_TOOL_NAMES.match(f)]
    if len(names) < min_cluster:
        return []
    keep = set(names)
    iocs["filenames"] = [f for f in iocs["filenames"] if f not in keep]
    if filtered is not None:
        filtered.append({
            "category": "filenames", "value": f"{len(names)} names",
            "reason": "analysis-tool process-name cluster, reported "
                      "separately as names the sample looks for"})
    return sorted(names, key=str.lower)


def exclude_filenames(iocs: dict[str, list[str]],
                      excluded: set[str]) -> dict[str, list[str]]:
    """Drop filename candidates whose lowercase form is in `excluded`.

    Used to keep import module names (kernel32.dll etc.) out of the
    filename category: they are import metadata, not dropped-file
    indicators, and stay visible as imports and strings."""
    lowered = {e.lower() for e in excluded}
    iocs["filenames"] = [f for f in iocs.get("filenames", [])
                         if f.lower() not in lowered]
    return iocs


def merge_iocs(
    per_file: dict[str, dict[str, list[str]]],
) -> dict[str, list[dict]]:
    """Merge per-file IOC maps into {category: [{value, sources}]} so every
    indicator names each file it came from."""
    merged: dict[str, dict[str, list[str]]] = defaultdict(
        lambda: defaultdict(list))
    for path, cats in per_file.items():
        for cat, values in cats.items():
            for v in values:
                merged[cat][v].append(path)
    return {
        cat: [{"value": v, "sources": sorted(srcs)}
              for v, srcs in sorted(vals.items())]
        for cat, vals in sorted(merged.items())
    }

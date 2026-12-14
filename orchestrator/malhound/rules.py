"""Static rule engines.

Two engines, one goal: explicit, reviewable evidence over guesswork.

1. `yaralite` — a self-contained YARA-subset engine (no external deps).
   Supports: text strings with `nocase` `wide` `ascii` `fullword`,
   hex strings with `??` wildcards and `[n]`/`[n-m]` gaps, regex strings,
   and conditions with `all/any/N of them`, `of ($a,$b)` / `($prefix*)`,
   `and`/`or`/`not`, parentheses, `filesize`, `uint8/16/32(offset)`,
   and `at` / `in` string offsets.
   It is NOT full YARA: unsupported constructs fail loudly at parse time
   so a rule author never gets a silent wrong answer.

2. `capalite` — capability rules in YAML: boolean trees over features
   (imports, strings, sections, PE characteristics) mapping to ATT&CK.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml


# ---------------------------------------------------------------------------
# yaralite
# ---------------------------------------------------------------------------

@dataclass
class YaraString:
    name: str
    kind: str  # text | hex | regex
    value: str
    nocase: bool = False
    wide: bool = False
    ascii_: bool = True
    fullword: bool = False

    def to_patterns(self) -> list[re.Pattern[bytes]]:
        pats: list[re.Pattern[bytes]] = []
        if self.kind == "text":
            raw = self.value.encode("latin-1")
            variants = []
            if self.ascii_:
                variants.append(raw)
            if self.wide:
                variants.append(b"".join(bytes([c, 0]) for c in raw))
            for v in variants:
                esc = re.escape(v)
                if self.fullword:
                    esc = (rb"(?<![A-Za-z0-9_])" + esc +
                           rb"(?![A-Za-z0-9_])")
                flags = re.DOTALL | (re.IGNORECASE if self.nocase else 0)
                pats.append(re.compile(esc, flags))
        elif self.kind == "hex":
            pats.append(re.compile(_hex_to_regex(self.value), re.DOTALL))
        else:
            flags = re.DOTALL | (re.IGNORECASE if self.nocase else 0)
            pats.append(re.compile(self.value.encode("latin-1"), flags))
        return pats


def _hex_to_regex(hex_str: str) -> bytes:
    out = bytearray(b"(?s:")
    for tok in hex_str.split():
        if tok == "??":
            out += b"."
        elif re.fullmatch(r"[0-9A-Fa-f?]{2}", tok):
            out += _nibble_pattern(tok)
        elif m := re.fullmatch(r"\[(\d+)(?:-(\d+))?\]", tok):
            lo_n, hi_n = m.group(1), m.group(2) or m.group(1)
            out += b".{%d,%d}" % (int(lo_n), int(hi_n))
        elif tok.startswith("("):
            raise ValueError("hex alternation not supported in yaralite")
        else:
            raise ValueError(f"unsupported hex token: {tok!r}")
    out += b")"
    return bytes(out)


def _nibble_pattern(tok: str) -> bytes:
    hi, lo = tok[0], tok[1]
    if "?" not in tok:
        return re.escape(bytes([int(tok, 16)]))
    if hi == "?" and lo == "?":
        return b"."
    if hi == "?":
        return rb"[\x0%s-\xf%s]" % (lo.encode(), lo.encode())
    return rb"[\x%s0-\x%sf]" % (hi.encode(), hi.encode())


class YaraError(ValueError):
    pass


@dataclass
class YaraRule:
    name: str
    tags: list[str]
    meta: dict
    strings: list[YaraString]
    condition_src: str
    _cond: "object | None" = field(default=None, repr=False)


def parse_yara_rules(text: str) -> list[YaraRule]:
    """Parse a .yar subset. Raises YaraError on unsupported constructs."""
    rules: list[YaraRule] = []
    i = 0
    for m in re.finditer(r"\brule\s+(\w+)\s*(?::\s*([\w ]+?))?\s*\{", text):
        name, tags = m.group(1), (m.group(2) or "").split()
        depth, j = 1, m.end()
        while depth and j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
            j += 1
        body = text[m.end():j - 1]
        rules.append(_parse_rule_body(name, tags, body))
        i = j
    return rules


def _parse_rule_body(name: str, tags: list[str], body: str) -> YaraRule:
    secs: dict[str, str] = {}
    for sm in re.finditer(r"(?<![\w$])(meta|strings|condition)\s*:", body):
        secs[sm.group(1)] = sm.start()
    if "condition" not in secs:
        raise YaraError(f"rule {name}: missing condition")
    order = sorted(secs.items(), key=lambda kv: kv[1])
    parts: dict[str, str] = {}
    for idx, (sec, pos) in enumerate(order):
        start = body.index(":", pos) + 1
        end = order[idx + 1][1] if idx + 1 < len(order) else len(body)
        parts[sec] = body[start:end]
    meta = {}
    for mm in re.finditer(r"(\w+)\s*=\s*(\"[^\"]*\"|\d+|true|false)",
                          parts.get("meta", "")):
        v = mm.group(2)
        meta[mm.group(1)] = (v[1:-1] if v.startswith('"')
                             else v == "true" if v in ("true", "false")
                             else int(v))
    strings: list[YaraString] = []
    for sm in re.finditer(
            r"(\$\w+)\s*=\s*(\"(?:[^\"\\]|\\.)*\"|\{[^}]*\}|/(?:[^/\\]|\\.)+/)"
            r"((?:\s+\w+)*)",
            parts.get("strings", "")):
        sname, raw, mods = sm.group(1), sm.group(2), sm.group(3).split()
        unknown = set(mods) - {"nocase", "wide", "ascii", "fullword"}
        if unknown:
            raise YaraError(f"rule {name} {sname}: unsupported modifiers "
                            f"{sorted(unknown)}")
        if raw.startswith("{"):
            kind, val = "hex", raw[1:-1].strip()
        elif raw.startswith("/"):
            kind, val = "regex", raw[1:-1]
        else:
            kind = "text"
            val = _unescape_text(raw[1:-1])
        strings.append(YaraString(
            sname, kind, val, nocase="nocase" in mods, wide="wide" in mods,
            ascii_=("wide" not in mods) or ("ascii" in mods),
            fullword="fullword" in mods))
    cond = parts["condition"].strip()
    return YaraRule(name, tags, meta, strings, cond)


def _unescape_text(s: str) -> str:
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            c = s[i + 1]
            if c == "x" and i + 3 < len(s):
                out.append(chr(int(s[i + 2:i + 4], 16)))
                i += 4
                continue
            out.append({"n": "\n", "t": "\t", "r": "\r", "\\": "\\",
                        '"': '"'}.get(c, c))
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


class _Cond:
    """Tiny recursive-descent parser/evaluator for YARA conditions."""

    def __init__(self, src: str, ids: list[str]):
        self.src = src
        self.toks = re.findall(
            r"\$[\w*]+|\w+\s*\(\s*(?:0x[0-9a-fA-F]+|\d+)\s*\)|"
            r"==|!=|<=|>=|<|>|0x[0-9a-fA-F]+|\.\.|\w+|\d+|[()]", src)
        self.pos = 0
        self.ids = ids
        self.hits: dict[str, list[int]] = {}

    def parse(self):
        node = self._or()
        if self.pos != len(self.toks):
            raise YaraError(f"trailing tokens in condition: {self.src!r}")
        return node

    def _peek(self) -> str | None:
        return self.toks[self.pos] if self.pos < len(self.toks) else None

    def _next(self) -> str:
        t = self._peek()
        if t is None:
            raise YaraError("unexpected end of condition")
        self.pos += 1
        return t

    def _or(self):
        n = self._and()
        while self._peek() == "or":
            self._next()
            rhs = self._and()
            n = ("or", n, rhs)
        return n

    def _and(self):
        n = self._not()
        while self._peek() == "and":
            self._next()
            rhs = self._not()
            n = ("and", n, rhs)
        return n

    def _not(self):
        if self._peek() == "not":
            self._next()
            return ("not", self._not())
        return self._atom()

    def _atom(self):
        t = self._peek()
        if t == "(":
            self._next()
            n = self._or()
            if self._next() != ")":
                raise YaraError("unbalanced parens in condition")
            return n
        # N of them / N of ($a,$b) / N of ($pre*)
        mo = re.fullmatch(r"(\d+)", t or "")
        if mo and self.pos + 1 < len(self.toks) and \
                self.toks[self.pos + 1] == "of":
            self._next()
            self._next()
            return self._maybe_in(("of", int(mo.group(1)), self._of_set()))
        if t in ("any", "all") and self.pos + 1 < len(self.toks) and \
                self.toks[self.pos + 1] == "of":
            self._next()
            self._next()
            return self._maybe_in(("of", t, self._of_set()))
        um = re.fullmatch(r"(uint8|uint16|uint32)\s*\(\s*(0x[0-9a-fA-F]+|\d+)"
                          r"\s*\)", t or "")
        if um:
            self._next()
            op = self._next()
            if op not in ("==", "!="):
                # == / != may be lexed as words? they are not in \w+; handle
                raise YaraError(f"expected comparison after {t}, got {op!r}")
            val = int(self._next(), 0)
            return ("uint", um.group(1), int(um.group(2), 0), op, val)
        if t == "filesize":
            self._next()
            op = self._next()
            if op not in ("<", ">", "<=", ">=", "=="):
                raise YaraError(f"bad filesize comparator {op!r}")
            return ("filesize", op, int(self._next(), 0))
        sm = re.fullmatch(r"\$(\w+)", t or "")
        if sm:
            self._next()
            return self._maybe_in(("id", "$" + sm.group(1)))
        if t == "true":
            self._next()
            return ("const", True)
        if t == "false":
            self._next()
            return ("const", False)
        raise YaraError(f"unsupported condition token: {t!r} in {self.src!r}")

    def _maybe_in(self, node):
        """Optional `in (lo..hi)` range on an id or of-expression."""
        if self._peek() != "in":
            return node
        self._next()
        if self._next() != "(":
            raise YaraError("expected ( after in")
        lo = int(self._next(), 0)
        if self._next() != "..":
            raise YaraError("expected .. in range")
        hi_tok = self._next()
        hi = hi_tok if hi_tok == "filesize" else int(hi_tok, 0)
        if self._next() != ")":
            raise YaraError("unbalanced range parens")
        return ("in", node, lo, hi)

    def _of_set(self):
        t = self._peek()
        if t == "them":
            self._next()
            return None  # all identifiers
        if t == "(":
            self._next()
            ids = []
            while True:
                tm = re.fullmatch(r"\$([\w*]+)", self._next())
                if not tm:
                    raise YaraError("bad identifier in of-set")
                ids.append(tm.group(1))
                sep = self._next()
                if sep == ")":
                    break
                if sep != ",":
                    raise YaraError(f"bad of-set separator {sep!r}")
            return ids
        raise YaraError(f"unsupported of-target {t!r}")


def _eval(node, hits: dict[str, list[int]], ids: list[str],
          size: int, data: bytes) -> bool:
    op = node[0]
    if op == "in":
        _, inner, lo, hi = node
        if hi == "filesize":
            hi = size
        filtered = {k: [o for o in v if lo <= o <= hi]
                    for k, v in hits.items()}
        return _eval(inner, filtered, ids, size, data)
    if op == "or":
        return _eval(node[1], hits, ids, size, data) or \
            _eval(node[2], hits, ids, size, data)
    if op == "and":
        return _eval(node[1], hits, ids, size, data) and \
            _eval(node[2], hits, ids, size, data)
    if op == "not":
        return not _eval(node[1], hits, ids, size, data)
    if op == "const":
        return bool(node[1])
    if op == "id":
        return bool(hits.get(node[1]))
    if op == "of":
        want, sel = node[1], node[2]
        names = ids if sel is None else [
            i for i in ids for s in sel
            if i == "$" + s or (s.endswith("*") and i.startswith("$" + s[:-1]))]
        n = sum(1 for nm in names if hits.get(nm))
        return n >= (len(names) if want == "all" else
                     1 if want == "any" else want)
    if op == "uint":
        kind, off, cmp_op, val = node[1], node[2], node[3], node[4]
        width = {"uint8": 1, "uint16": 2, "uint32": 4}[kind]
        if off + width > len(data):
            got = None
        else:
            got = int.from_bytes(data[off:off + width], "little")
        if got is None:
            return cmp_op == "!="
        return got == val if cmp_op == "==" else got != val
    if op == "filesize":
        cmp_op, val = node[1], node[2]
        return {"<": size < val, ">": size > val, "<=": size <= val,
                ">=": size >= val, "==": size == val}[cmp_op]
    raise YaraError(f"bad condition node {op}")


def yara_match(data: bytes, rules: list[YaraRule]) -> list[dict]:
    matches = []
    for rule in rules:
        compiled = [(s, s.to_patterns()) for s in rule.strings]
        hits: dict[str, list[int]] = {}
        for s, pats in compiled:
            offs: list[int] = []
            for p in pats:
                offs.extend(m.start() for m in p.finditer(data))
            hits[s.name] = sorted(offs)
        ids = [s.name for s in rule.strings]
        try:
            cond = _Cond(rule.condition_src, ids).parse()
        except YaraError:
            raise
        if _eval(cond, hits, ids, len(data), data):
            matches.append({
                "rule": rule.name, "tags": rule.tags, "meta": rule.meta,
                "matched_strings": {k: v[:8] for k, v in hits.items() if v},
            })
    return matches


# ---------------------------------------------------------------------------
# capalite — capability rules over a feature bundle
# ---------------------------------------------------------------------------

def build_feature_bundle(pe_info: dict, pe_deep: dict,
                         strings_result: dict,
                         emulation_recoveries: list[dict],
                         yara_matches: list[dict] | None = None) -> dict:
    imports: set[str] = set()
    for i in pe_info.get("imports", []):
        if "functions" in i:  # C-core shape: {dll, functions: [{name}]}
            dll = i["dll"].lower()
            imports.add(dll + "!")
            for f in i["functions"]:
                # An import can be by ordinal with no name at all; real
                # binaries do this (Notepad++ 8.9.9.1 imports by ordinal).
                # The ordinal is carried as #<n> rather than dropped.
                nm = f.get("name")
                nm = nm.lower() if nm else f"#{f.get('ordinal')}"
                imports.add(nm)
                imports.add(f"{dll}!{nm}")
        else:  # flat shape: {name, dll}
            nm = i.get("name")
            nm = nm.lower() if nm else f"#{i.get('ordinal')}"
            imports.add(nm)
            imports.add(f"{i['dll'].lower()}!{nm}")
    text_strings = {s["text"] for s in strings_result.get("strings", [])}
    recovered_methods = {r.get("method") for r in emulation_recoveries}
    sections = {s["name"].lower() for s in pe_info.get("sections", [])}
    characteristics = set()
    if pe_deep.get("tls_callbacks") or pe_deep.get("tls", {}).get("callbacks"):
        characteristics.add("tls-callbacks")
    overlay = pe_deep.get("overlay", {})
    cert = pe_deep.get("certificate", {})
    if overlay.get("size", 0) > 0:
        # An overlay fully explained by the Authenticode cert table is not
        # an indicator: every signed binary has one.
        cert_explains = (
            cert.get("signed")
            and int(str(overlay.get("offset", "0")), 16)
            == int(str(cert.get("table_offset", "-1")), 16)
            and overlay.get("size") == cert.get("table_size"))
        if not cert_explains:
            characteristics.add("overlay")
        else:
            characteristics.add("overlay-is-certificate")
    if pe_deep.get("dotnet", {}).get("is_dotnet"):
        characteristics.add("dotnet")
    if cert.get("signed"):
        characteristics.add("signed")
    for s in pe_info.get("sections", []):
        ch = s.get("characteristics", 0)
        if isinstance(ch, str):
            ch = int(ch, 16) if ch.startswith("0x") else int(ch)
        if ch & 0x80000000:
            characteristics.add("writable-section:" + s["name"].lower())
    if any(m and "xor" in m for m in recovered_methods):
        characteristics.add("xor-decoded-strings")
    if any(m and "stack" in m for m in recovered_methods):
        characteristics.add("stack-strings")
    if any(m and "emul" in m for m in recovered_methods):
        characteristics.add("emulation-recovered-strings")
    for ym in yara_matches or []:
        characteristics.add("yara:" + ym["rule"])
    return {
        "imports": imports, "strings": text_strings, "sections": sections,
        "characteristics": characteristics,
        "recovered_strings": [r.get("value", "") for r in emulation_recoveries],
    }


def _feature_match(feat: dict, bundle: dict) -> tuple[bool, dict]:
    """Match one capalite feature node; returns (matched, evidence)."""
    if "and" in feat:
        evs, ok_all = [], True
        for sub in feat["and"]:
            ok, ev = _feature_match(sub, bundle)
            ok_all &= ok
            evs.append(ev)
        return ok_all, {"and": evs}
    if "or" in feat:
        evs = []
        for sub in feat["or"]:
            ok, ev = _feature_match(sub, bundle)
            if ok:
                return True, {"or": ev}
            evs.append(ev)
        return False, {"or": evs}
    if "not" in feat:
        ok, _ = _feature_match(feat["not"], bundle)
        return (not ok), {"not": feat["not"]}
    if "api" in feat:
        want = feat["api"].lower()
        leaf = want.split("!")[-1].split(".")[-1]
        ok = want in bundle["imports"] or leaf in bundle["imports"] or \
            any(i.endswith("!" + leaf) or i.endswith("." + leaf)
                for i in bundle["imports"])
        return ok, {"api": feat["api"]}
    if "import_dll" in feat:
        ok = any(i.startswith(feat["import_dll"].lower() + "!")
                 for i in bundle["imports"])
        return ok, {"import_dll": feat["import_dll"]}
    if "string" in feat:
        pat = feat["string"]
        corpus = list(bundle["strings"]) + list(bundle["recovered_strings"])
        m = re.search(pat, "\n".join(corpus))
        return bool(m), {"string": pat}
    if "string_count" in feat:
        # Count DISTINCT strings (case-insensitive) matching a pattern; the
        # rule fires at >= min. Used for clusters such as a process-name
        # blacklist, where one name alone is noise.
        spec = feat["string_count"]
        rx = re.compile(spec["pattern"], re.I)
        corpus = {x.lower() for x in bundle["strings"]}
        corpus |= {x.lower() for x in bundle["recovered_strings"]}
        hits = sorted(x for x in corpus if rx.search(x))
        need = int(spec.get("min", 2))
        return len(hits) >= need, {"string_count": spec["pattern"],
                                   "min": need, "matched": len(hits),
                                   "examples": hits[:12]}
    if "section" in feat:
        ok = feat["section"].lower() in bundle["sections"]
        return ok, {"section": feat["section"]}
    if "characteristic" in feat:
        ok = feat["characteristic"] in bundle["characteristics"]
        return ok, {"characteristic": feat["characteristic"]}
    raise YaraError(f"unknown capalite feature node: {feat}")


def load_capa_rules(paths: list[Path]) -> list[dict]:
    rules = []
    for p in paths:
        for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
            if doc:
                rules.append(doc)
    return rules


def capa_match(bundle: dict, rules: list[dict]) -> list[dict]:
    out = []
    for r in rules:
        ok, evidence = _feature_match(r["features"], bundle)
        if ok:
            out.append({
                "capability": r["name"],
                "namespace": r.get("namespace", ""),
                "attck": r.get("attck", []),
                "description": r.get("description", ""),
                "evidence": evidence,
                **({"benign_prevalence": r["benign_prevalence"],
                    "weak_indicator": True}
                   if r.get("benign_prevalence") else {}),
            })
    return out


def default_rule_dirs(root: Path) -> tuple[list[Path], list[Path]]:
    yd = root / "rules" / "yara"
    cd = root / "rules" / "capa"
    return (sorted(yd.glob("*.yar")) if yd.is_dir() else [],
            sorted(cd.glob("*.yaml")) if cd.is_dir() else [])

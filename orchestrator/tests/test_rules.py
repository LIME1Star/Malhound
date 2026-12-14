"""yaralite + capalite engine tests."""
import textwrap

import pytest

from malhound.rules import (YaraError, build_feature_bundle, capa_match,
                            load_capa_rules, parse_yara_rules, yara_match)


def yar(src: str):
    return parse_yara_rules(textwrap.dedent(src))


class TestYaraLite:
    def test_text_nocase_wide(self):
        rules = yar('''
            rule r1 { strings: $a = "Evil" nocase condition: any of them }
        ''')
        assert yara_match(b"xx eViL yy", rules)[0]["rule"] == "r1"
        assert not yara_match(b"xx good yy", rules)
        rules = yar('''
            rule r2 { strings: $a = "Evil" wide condition: any of them }
        ''')
        assert yara_match(b"E\x00v\x00i\x00l\x00", rules)
        assert not yara_match(b"Evil", rules)

    def test_hex_wildcards_and_gaps(self):
        rules = yar('''
            rule h1 { strings: $a = { 4D 5A ?? 00 [1-3] 50 45 }
                      condition: any of them }
        ''')
        assert yara_match(b"\x00MZ\x99\x00XXPE", rules)
        assert not yara_match(b"\x00MZ\x99\x00XXXXXPE", rules)

    def test_nibble_wildcard(self):
        rules = yar('rule n { strings: $a = { E8 00 00 00 00 5? }'
                    ' condition: any of them }')
        assert yara_match(b"\xe8\0\0\0\0\x58", rules)   # pop eax
        assert yara_match(b"\xe8\0\0\0\0\x5f", rules)   # pop edi
        assert not yara_match(b"\xe8\0\0\0\0\x60", rules)

    def test_of_counts_and_boolean(self):
        rules = yar('''
            rule two {
                strings:
                    $a = "aaa" $b = "bbb" $c = "ccc"
                condition:
                    2 of them and not $c
            }
        ''')
        assert yara_match(b"aaa bbb", rules)
        assert not yara_match(b"aaa bbb ccc", rules)

    def test_uint_and_filesize(self):
        rules = yar('''
            rule mz {
                strings: $a = "DOS"
                condition: uint16(0) == 0x5A4D and filesize > 4 and $a
            }
        ''')
        assert yara_match(b"MZxxDOSxxxxx", rules)
        assert not yara_match(b"MZxx", rules)

    def test_unsupported_modifier_fails_loudly(self):
        with pytest.raises(YaraError):
            yar('rule x { strings: $a = "e" xor condition: any of them }')

    def test_matched_offsets_reported(self):
        rules = yar('rule o { strings: $a = "abc" condition: any of them }')
        m = yara_match(b"xxabcxxabc", rules)[0]
        assert m["matched_strings"]["$a"] == [2, 7]


class TestCapaLite:
    def _bundle(self, imports=(), characteristics=(), strings=()):
        return {"imports": {i.lower() for i in imports},
                "strings": set(strings), "sections": set(),
                "characteristics": set(characteristics),
                "recovered_strings": []}

    def test_injection_triad(self, tmp_path):
        rules = load_capa_rules([tmp_path / "r.yaml"]) if False else [{
            "name": "inject", "namespace": "p/i", "attck": ["T1055"],
            "features": {"and": [{"api": "kernel32.VirtualAllocEx"},
                                 {"api": "kernel32.WriteProcessMemory"},
                                 {"api": "kernel32.CreateRemoteThread"}]}}]
        b = self._bundle(imports=["kernel32.dll!virtualallocex",
                                  "kernel32.dll!writeprocessmemory",
                                  "kernel32.dll!createremotethread"])
        assert capa_match(b, rules)[0]["capability"] == "inject"
        b2 = self._bundle(imports=["kernel32.dll!virtualallocex"])
        assert not capa_match(b2, rules)

    def test_not_and_or(self):
        rules = [{"name": "r", "features":
                  {"and": [{"characteristic": "overlay"},
                           {"not": {"characteristic": "signed"}}]}}]
        assert capa_match(self._bundle(characteristics=["overlay"]), rules)
        assert not capa_match(
            self._bundle(characteristics=["overlay", "signed"]), rules)

    def test_bundle_from_real_analysis(self):
        pe_info = {"imports": [{"name": "LoadLibraryA", "dll": "kernel32.dll"},
                               {"name": "GetProcAddress", "dll": "kernel32.dll"}],
                   "sections": [{"name": ".text", "characteristics": 0}]}
        bundle = build_feature_bundle(
            pe_info, {"overlay": {"size": 500}, "tls_callbacks": []},
            {"strings": []},
            [{"method": "xor_decode", "value": "http://x/"}],
            yara_matches=[{"rule": "embedded_pe"}])
        assert "kernel32.loadlibrarya" in bundle["imports"] or \
            "loadlibrarya" in bundle["imports"]
        assert "overlay" in bundle["characteristics"]
        assert "xor-decoded-strings" in bundle["characteristics"]
        assert "yara:embedded_pe" in bundle["characteristics"]
        default = load_capa_rules(
            sorted(__import__("pathlib").Path(
                __file__).parents[1].glob("malhound/rules/capa/*.yaml")))
        caps = {c["capability"] for c in capa_match(bundle, default)}
        assert "resolve APIs dynamically" in caps
        assert "decode strings with XOR" in caps
        assert "carry appended overlay data" in caps
        assert "reference an embedded PE" in caps


def test_in_range_excludes_own_header():
    # embedded_pe must not fire on a file whose only MZ is its own header.
    rules = yar('''
        rule emb {
            strings: $mz = { 4D 5A 90 00 }
            condition: uint16(0) == 0x5A4D and any of ($mz*) in (1..filesize)
        }
    ''')
    own_only = b"MZ\x90\x00" + b"\x00" * 500
    assert not yara_match(own_only, rules)
    embedded = b"MZ\x90\x00" + b"\x00" * 100 + b"MZ\x90\x00" + b"\x00" * 100
    assert yara_match(embedded, rules)


def test_id_in_range():
    rules = yar('rule r { strings: $a = "ab" condition: $a in (5..10) }')
    assert not yara_match(b"ab........", rules)
    assert yara_match(b".....ab...", rules)


def test_ordinal_only_import_does_not_crash_the_feature_bundle():
    """Notepad++ 8.9.9.1 imports by ordinal; an ordinal entry has no name
    and used to raise KeyError('name') inside the rules stage."""
    from malhound.rules import build_feature_bundle
    pe_info = {"imports": [
        {"dll": "KERNEL32.dll", "functions": [
            {"name": "CreateFileW", "ordinal": None},
            {"name": None, "ordinal": 17},
        ]},
        {"dll": "WS2_32.dll", "ordinal": 3},
    ], "sections": []}
    b = build_feature_bundle(pe_info, {}, {"strings": []}, [])
    assert "createfilew" in b["imports"]
    assert "kernel32.dll!#17" in b["imports"]      # ordinal kept, not dropped
    assert "ws2_32.dll!#3" in b["imports"]

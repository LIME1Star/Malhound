"""Windowed entropy, key pairing and static trial decryption.

Fixtures are synthetic: a stub prefix plus harmless filler text, encrypted
with a made-up key. No real payload or key is used.
"""
import hashlib
import os
import random

from malhound import blobscan as b

STUB = bytes.fromhex("fc4883e4f0e8c0000000")
PLAIN = STUB + (b"wininet\x00" + b"10.9.8.7\x00" + b"UA-for-test\x00") * 40


def _rand(n, seed):
    return random.Random(seed).randbytes(n)


def image(blob: bytes, key: bytes, key_first=True, gap=0):
    pad = b"config path value name\0" * 120   # low-entropy string-table filler
    mid = key + b"\0" * gap + blob if key_first else blob + b"\0" * gap + key
    return pad + mid + pad, len(pad) + (len(key) + gap if key_first else 0)


def test_region_found_inside_low_entropy_section():
    blob = _rand(900, 1)
    data, off = image(blob, _rand(32, 2))
    regs = b.high_entropy_regions(data, [(".rdata", 0, len(data))])
    assert len(regs) == 1
    r = regs[0]
    assert abs(r["offset"] - (off - 32)) <= 8 and r["size"] >= 880
    # section-average entropy would have missed it
    assert b.entropy(data) < 6.5


def test_plain_text_has_no_region():
    data = b"config path value name\0" * 300
    assert b.high_entropy_regions(data, [(".rdata", 0, len(data))]) == []


def test_trial_decrypt_recovers_rc4_then_xor_with_adjacent_key():
    key = _rand(32, 3)
    blob = b.rc4(key, b.xor_rep(key, PLAIN))   # inverse of "RC4 then XOR"
    data, off = image(blob, key)
    reg = b.high_entropy_regions(data, [(".rdata", 0, len(data))])[0]
    t = b.trial_decrypt(data, reg)
    assert t and t["method"] == "RC4 then XOR"
    assert t["key_side"] == "before" and t["key_len"] == 32
    assert t["blob_offset"] == off
    assert "recovered by trial decryption" in t["label"]
    assert t["payload"]["ipv4"] == ["10.9.8.7"]
    assert "wininet" in t["payload"]["strings"]
    # the key itself is never stored, only its hash
    assert key.hex() not in str(t)
    assert t["key_sha256"] == hashlib.sha256(key).hexdigest()


def test_trial_decrypt_rejects_random_blob_and_wrong_key():
    blob = _rand(900, 5)
    data, _ = image(blob, _rand(32, 6))
    reg = b.high_entropy_regions(data, [(".rdata", 0, len(data))])[0]
    assert b.trial_decrypt(data, reg) is None


def test_key_after_region_and_xor_only():
    key = _rand(16, 7)
    blob = b.xor_rep(key, PLAIN)
    data, _ = image(blob, key, key_first=False)
    # plain XOR keeps text structure, so the region may not be hot; test the
    # scheme directly with an explicit region
    reg = {"section": ".rdata", "offset": data.index(blob), "size": len(blob)}
    t = b.trial_decrypt(data, reg)
    assert t and t["method"] == "XOR(repeating key)" and t["key_side"] == "after"


def test_api_hash_table_matches_known_resolution():
    t = b.api_hash_table()
    assert t[0x359B65F9] == "kernel32.dll!LoadLibraryA"
    assert t[0x60394138] == "wininet.dll!InternetOpenA"

"""Stager config parsing, recovered-IOC table rows, IOC noise handling.

Synthetic stub only: hand-built bytes in the same instruction layout as a
reverse_http stager, with made-up host/URI. No real payload.
"""
import struct

from malhound import blobscan as b
from malhound.iocs import (extract_iocs, split_analysis_tool_names)
from malhound.report.report import RECOVERED_LABEL, recovered_ioc_rows


def _h(mod, fn):
    return b._ror13_hash(fn, mod)


def make_stub(port=8443, flags=0x84A83200, retries=7, delay=3000):
    mov_r10 = lambda v: b"\x41\xba" + struct.pack("<I", v)
    out = bytearray()
    out += b"\xfc\x48\x83\xe4\xf0"
    out += mov_r10(_h("kernel32.dll", "LoadLibraryA"))
    out += mov_r10(_h("wininet.dll", "InternetOpenA"))
    out += b"\x49\xc7\xc0" + struct.pack("<I", port)           # mov r8, port
    out += mov_r10(_h("wininet.dll", "InternetConnectA"))
    out += b"\x48\xb8" + struct.pack("<Q", flags)              # movabs rax
    out += mov_r10(_h("wininet.dll", "HttpOpenRequestA"))
    out += b"\x6a" + bytes([retries]) + b"\x5f"                # push n; pop rdi
    out += mov_r10(_h("wininet.dll", "InternetSetOptionA"))
    out += mov_r10(_h("wininet.dll", "HttpSendRequestA"))
    out += b"\x48\xc7\xc1" + struct.pack("<I", delay)          # mov rcx, delay
    out += mov_r10(_h("kernel32.dll", "Sleep"))
    out += b"\x00Mozilla/5.0 (TestAgent) Test/1.0\x00198.51.100.7\x00"
    out += b"/abcdefghijklmnopqrstuvwxyz0123456789\x00"
    return bytes(out)


def test_stager_settings_read_by_pattern():
    pl = b.analyze_payload(make_stub())
    st = pl["stager"]
    assert st["host"] == "198.51.100.7" and st["port"] == 8443
    assert st["https"] is True and st["ignore_cert_errors"] is True
    assert st["retry_count"] == 7 and st["retry_delay_ms"] == 3000
    assert st["user_agent"].startswith("Mozilla/5.0 (TestAgent)")
    assert st["uri"].startswith("/abcdef") and st["uri_length"] == 37


def test_plain_http_flags_and_non_http_payload():
    st = b.analyze_payload(make_stub(flags=0x80000000))["stager"]
    assert st["https"] is False and st["ignore_cert_errors"] is False
    assert b.analyze_payload(b"\xfc\x48\x83\xe4\xf0" + b"\x90" * 40)[
        "stager"] is None


def test_recovered_rows_are_labeled_and_hold_no_secret_bytes():
    key = bytes(range(32))
    pl = b.analyze_payload(make_stub())
    finding = {"kind": "trial_decryption", "data": {"recovered": [{
        "method": "RC4 then XOR", "key_offset": 100, "key_len": 32,
        "key_sha256": "ab" * 32, "region": {"offset": 132, "size": 900,
                                            "sha256": "cd" * 32},
        "payload": pl}]}}
    rows = recovered_ioc_rows([finding])
    by = {r["type"]: r for r in rows}
    assert by["c2_endpoint"]["value"] == "198.51.100.7:8443"
    assert by["https"]["value"] == "yes"
    for t in ("uri", "user_agent", "retry_count", "retry_delay_ms",
              "key_sha256", "encrypted_blob_sha256",
              "decrypted_payload_sha256"):
        assert t in by
    assert all(r["label"] == RECOVERED_LABEL for r in rows)
    assert key.hex() not in str(rows)
    assert recovered_ioc_rows([]) == []


def test_private_c2_is_noted():
    stub = make_stub().replace(b"198.51.100.7", b"192.168.1.9\0\0\0\0")
    finding = {"kind": "trial_decryption", "data": {"recovered": [{
        "key_len": 32, "key_offset": 1, "key_sha256": "ab" * 32,
        "region": {"offset": 2, "sha256": "cd" * 32},
        "payload": b.analyze_payload(stub)}]}}
    row = next(r for r in recovered_ioc_rows([finding])
               if r["type"] == "c2_endpoint")
    assert row["value"] == "192.168.1.9:8443"
    assert "private" in row["note"]


def test_toolchain_boilerplate_is_filtered_not_silently_dropped():
    filtered = []
    out = extract_iocs(["https://gcc.gnu.org/bugs/", "evil-c2.com"], filtered)
    assert "gcc.gnu.org" not in out.get("domains", [])
    assert "https://gcc.gnu.org/bugs/" not in out.get("urls", [])
    assert "evil-c2.com" in out["domains"]
    reasons = {f["value"] for f in filtered}
    assert {"gcc.gnu.org", "https://gcc.gnu.org/bugs/"} <= reasons


def test_tool_name_cluster_split_from_filenames():
    iocs = {"filenames": ["x64dbg.exe", "ollydbg.exe", "wireshark.exe",
                          "procmon.exe", "vboxservice.exe", "dropper.exe"]}
    filtered = []
    names = split_analysis_tool_names(iocs, filtered)
    assert len(names) == 5 and iocs["filenames"] == ["dropper.exe"]
    assert filtered and "reported separately" in filtered[0]["reason"]
    # fewer than 5 stay as ordinary filenames
    few = {"filenames": ["x64dbg.exe", "ida.exe", "dropper.exe"]}
    assert split_analysis_tool_names(few) == []
    assert len(few["filenames"]) == 3

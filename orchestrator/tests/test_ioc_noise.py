from malhound.iocs import extract_iocs
from malhound.strings import classify


def test_loopback_and_broadcast_are_filtered_but_listed():
    f: list = []
    out = extract_iocs(["SNQUERY: 127.0.0.1:AAAAAA", "to 255.255.255.255",
                        "c2 185.220.101.4"], f)
    assert out["ipv4"] == ["185.220.101.4"]
    assert {(x["value"], x["reason"].split(" (")[0]) for x in f} == {
        ("127.0.0.1", "loopback address"),
        ("255.255.255.255", "wildcard/broadcast sentinel")}


def test_loopback_kept_when_caller_does_not_opt_in():
    assert extract_iocs(["127.0.0.1"])["ipv4"] == ["127.0.0.1"]


def test_filename_like_strings_are_not_domains():
    assert classify("index.html") == "none"
    assert classify("libc.so.0") == "none"
    assert classify("evil-c2.ru") == "domain"
    assert classify("/proc/self/exe") == "path"
    assert classify("busybox") == "command"


def test_elf_pipeline_surfaces_notable_strings_and_audit_headline(tmp_path):
    import threading
    from malhound.analysis.static_analysis import run_static_analysis
    from malhound.audit import audit_investigation
    from malhound.db import Store
    from malhound.jobs import JobContext
    from malhound.report.report import render_html
    from malhound.samples import import_sample
    from tests.test_elf import make_elf32_arm
    junk = (b"\0M-SEARCH * HTTP/1.1\0/usr/bin/reboot\0busybox\0"
            b"SNQUERY: 127.0.0.1:AAAAAA\0Windows XP\0index.html\0")
    store = Store(tmp_path / "d")
    inv = store.create_investigation("n")
    f = tmp_path / "a.elf"
    f.write_bytes(make_elf32_arm(junk + b"\0" * 8))
    sid = import_sample(store, inv, f)
    ctx = JobContext(store, store.job_create("static", "sample", sid),
                     threading.Event())
    run_static_analysis(store, ctx, sid)
    fnd = {x["kind"]: x["data"] for x in store.findings_for(sid)}
    cats = fnd["notable_strings"]["by_category"]
    assert {"discovery_protocol", "power_command", "shell_or_tool",
            "windows_reference"} <= set(cats)
    assert fnd["static_iocs"]["iocs"]["ipv4"] == []
    assert any(x["value"] == "127.0.0.1" for x in fnd["static_iocs"]["filtered"])
    a = audit_investigation(store, inv)["samples"][0]
    assert a["unsupported_stage_count"] >= 0 and a["scored_stages"] > 0
    out = tmp_path / "r.html"
    render_html(store, inv, str(out))
    assert "scored stages present" in out.read_text()
    store.close()

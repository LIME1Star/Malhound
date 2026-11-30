"""Default capability/YARA rules for injection, anti-analysis and evasion.

All inputs are synthetic (no real sample). Each rule has a positive case and
a near-miss negative so a widened rule cannot silently start matching
everything.
"""
from pathlib import Path

from malhound.rules import (capa_match, default_rule_dirs, load_capa_rules,
                            parse_yara_rules, yara_match)

ROOT = Path(__file__).resolve().parent.parent / "malhound"
YARA, CAPA = default_rule_dirs(ROOT)
RULES = load_capa_rules(CAPA)


def bundle(apis=(), strings=(), chars=()):
    imports = set()
    for a in apis:
        dll, fn = a.lower().split(".")
        imports |= {fn, f"{dll}.dll!{fn}", f"{dll}!"}
    return {"imports": imports, "strings": set(strings), "sections": set(),
            "characteristics": set(chars), "recovered_strings": []}


def caps(**kw):
    return {c["capability"] for c in capa_match(bundle(**kw), RULES)}


EARLY = ["kernel32.CreateProcessA", "kernel32.VirtualAllocEx",
         "kernel32.WriteProcessMemory", "kernel32.QueueUserAPC",
         "kernel32.ResumeThread"]


def test_early_bird_apc_needs_the_whole_set():
    assert "inject via Early Bird APC" in caps(apis=EARLY)
    assert "inject via Early Bird APC" not in caps(apis=EARLY[:-1])
    # the old rule required CreateRemoteThread; APC alone must not match it
    assert "inject into remote process" not in caps(apis=EARLY)


def test_thread_hijack_and_hollowing():
    hij = ["kernel32.GetThreadContext", "kernel32.SetThreadContext",
           "kernel32.ResumeThread", "kernel32.WriteProcessMemory"]
    assert "hijack thread context" in caps(apis=hij)
    assert "hijack thread context" not in caps(apis=hij[1:])
    assert "hollow a process via NtUnmapViewOfSection" in caps(
        apis=["kernel32.WriteProcessMemory"],
        strings=["NtUnmapViewOfSection"])
    assert "hollow a process via NtUnmapViewOfSection" not in caps(
        strings=["NtUnmapViewOfSection"])


def test_process_blacklist_needs_a_cluster():
    names = ["x64dbg.exe", "ollydbg.exe", "wireshark.exe", "procmon.exe",
             "vboxservice.exe"]
    api = ["kernel32.CreateToolhelp32Snapshot"]
    assert "list analysis-tool and VM process names" in caps(
        apis=api, strings=names)
    assert "list analysis-tool and VM process names" not in caps(
        apis=api, strings=names[:4])
    assert "list analysis-tool and VM process names" not in caps(
        strings=names)  # no enumeration API


def test_etw_amsi_unhook():
    vp = ["kernel32.VirtualProtect"]
    assert "patch ETW event writing" in caps(apis=vp,
                                             strings=["EtwEventWrite"])
    assert "patch ETW event writing" not in caps(strings=["EtwEventWrite"])
    amsi = dict(apis=vp + ["kernel32.LoadLibraryA"],
                strings=["amsi.dll", "AmsiScanBuffer"])
    assert "patch AMSI scan functions" in caps(**amsi)
    assert "patch AMSI scan functions" not in caps(
        apis=vp + ["kernel32.LoadLibraryA"], strings=["amsi.dll"])
    unh = dict(apis=vp + ["kernel32.ReadFile"],
               strings=["C:\\x\\ntdll.dll", ".text"])
    assert "reload clean ntdll from disk (unhooking)" in caps(**unh)
    assert "reload clean ntdll from disk (unhooking)" not in caps(
        apis=vp + ["kernel32.ReadFile"], strings=["ntdll.dll"])


def test_sandbox_resource_and_cursor_checks():
    res = ["kernel32.GetSystemInfo", "kernel32.GlobalMemoryStatusEx",
           "kernel32.GetTickCount64"]
    assert "check sandbox resources (CPU, RAM, uptime)" in caps(apis=res)
    assert "check sandbox resources (CPU, RAM, uptime)" not in caps(
        apis=res[:2])
    cur = ["user32.GetCursorPos", "kernel32.Sleep"]
    assert "check for user activity (cursor movement)" in caps(
        apis=cur, strings=["cursor did not move for 1.5s"])
    assert "check for user activity (cursor movement)" not in caps(apis=cur)


def test_peb_beingdebugged_yara():
    rules = []
    for p in YARA:
        rules += parse_yara_rules(p.read_text(encoding="utf-8"))
    hit = b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00\x90\x80\x78\x02\x00"
    miss = b"\x65\x48\x8b\x04\x25\x60\x00\x00\x00\x90\x90\x90"
    names = lambda d: {m["rule"] for m in yara_match(d, rules)}
    assert "peb_beingdebugged_check" in names(hit)
    assert "peb_beingdebugged_check" not in names(miss)

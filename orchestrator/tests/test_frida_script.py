"""Runs the real hook script text in node with a fake Frida runtime and a
fake guest memory model. Proves the argument decoders, not Frida itself:
implemented, untested on a real VM."""
import json
import shutil
import subprocess
import pytest
from malhound.dynamic.agent import FRIDA_AGENT_SCRIPT

pytestmark = pytest.mark.skipif(shutil.which("node") is None,
                                reason="node not available")

HARNESS = r"""
const mem = new Map(); // addr -> byte
class P {
  constructor(a) { this.a = a; }
  isNull() { return this.a === 0; }
  add(n) { return new P(this.a + n); }
  readU8() { if (!mem.has(this.a)) throw new Error("access violation at 0x" + this.a.toString(16)); return mem.get(this.a); }
  readU16() { return this.readU8() | (mem.get(this.a + 1) << 8); }
  readUtf16String(max) {
    let s = ""; for (let i = 0; i < max; i++) { const c = this.add(2*i).readU16(); if (c === 0) break; s += String.fromCharCode(c); } return s; }
  toInt32() { return this.a | 0; }
  toString() { return "0x" + this.a.toString(16); }
}
function putw(addr, str) { for (let i = 0; i < str.length; i++) { mem.set(addr+2*i, str.charCodeAt(i)); mem.set(addr+2*i+1, 0);} mem.set(addr+2*str.length,0); mem.set(addr+2*str.length+1,0); }
const callbacks = {}; const sent = [];
const names = []; global.Module = { findExportByName: (m, f) => { names.push(f); return new P(0x1000 + names.length - 1); } };
global.Interceptor = { attach: (addr, cb) => { callbacks[names[addr.a - 0x1000]] = cb; } };
global.send = m => sent.push(m);
%SCRIPT%
function fire(fn, argv) { callbacks[fn].onEnter(argv.map(x => x instanceof P ? x : new P(x))); }
putw(0x2000, "C:\\Users\\x\\evil.dll");
putw(0x3000, "cmd.exe /c whoami");
putw(0x4000, "C:\\Windows\\cmd.exe");
putw(0x5000, "RunKey");
// sockaddr_in 203.0.113.9:4444
[2,0,0x11,0x5c,203,0,113,9].forEach((b,i)=>mem.set(0x6000+i,b));
// bad pointer for decode failure path
fire("CreateFileW", [0x2000, 0x40000000]);
fire("CreateProcessW", [0x4000, 0x3000]);
fire("RegSetValueExW", [0x80000001, 0x5000]);
fire("connect", [0x100, 0x6000, 16]);
fire("WriteFile", [0x1, 0x2, 512]);
fire("CreateFileW", [0x9999, 1]);
console.log(JSON.stringify(sent));
"""


def _run():
    code = HARNESS.replace("%SCRIPT%", FRIDA_AGENT_SCRIPT)
    out = subprocess.run(["node", "-e", code], capture_output=True,
                         text=True, timeout=20)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_arguments_are_decoded():
    ev = _run()
    by = {}
    for e in ev:
        by.setdefault(e["operation"], []).append(e)
    assert by["CreateFileW"][0]["args"]["path"] == "C:\\Users\\x\\evil.dll"
    cp = by["CreateProcessW"][0]["args"]
    assert cp["image"] == "C:\\Windows\\cmd.exe"
    assert cp["cmdline"] == "cmd.exe /c whoami"
    assert by["RegSetValueExW"][0]["args"]["name"] == "RunKey"
    net = by["connect"][0]["args"]
    assert (net["ip"], net["port"]) == ("203.0.113.9", 4444)
    assert by["WriteFile"][0]["args"]["bytes"] == 512
    assert "note" not in by["CreateFileW"][0]


def test_unreadable_pointer_reports_decode_failure_not_a_value():
    ev = _run()
    bad = [e for e in ev if e["operation"] == "CreateFileW"][1]
    assert "decode failed" in bad["note"]
    assert bad["args"] == {}


def test_summary_states_registry_limit():
    assert "not resolved" in FRIDA_AGENT_SCRIPT

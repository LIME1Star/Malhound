"""Frida collector for the isolated guest (PRD 10.2).

The collector runs on the HOST and attaches through a frida-server inside
the verified guest, reachable on the contained analysis network at
VMProfile.frida_address. It spawns the delivered sample suspended, loads
the hook script, streams messages, and resumes execution. Hook attach
failures and undecodable arguments are reported per-hook as partial
events; nothing is implied as observed.

Frida is an optional dependency (pyproject extra "dynamic"). Importing it
fails closed with a clear error - a run cannot start without it.
"""
from __future__ import annotations

from typing import Any, Callable

# Hook script: the API categories the PRD lists. Per-hook attach failures
# are reported as a hook_summary limitation so the timeline shows exactly
# what was NOT collected.
FRIDA_AGENT_SCRIPT = r"""
'use strict';
// Argument decoders (MH-017). Each returns a plain object whose keys match
// what the static-dynamic linker looks for (path, key, host/ip/port, image,
// cmdline). A pointer that cannot be read yields a decode_error instead of
// a made-up value. Implemented, untested on a real VM.
const MAXLEN = 512;
function wstr(p) {
  if (p === null || p.isNull()) return null;
  return p.readUtf16String(MAXLEN);
}
function hex(p) { return p === null ? null : p.toString(); }
function sockaddr(p) {
  if (p === null || p.isNull()) return {};
  const fam = p.readU16();
  if (fam === 2) {
    const port = (p.add(2).readU8() << 8) | p.add(3).readU8();
    const ip = [4, 5, 6, 7].map(i => p.add(i).readU8()).join(".");
    return {family: "ipv4", ip, host: ip, port};
  }
  if (fam === 23) {
    const port = (p.add(2).readU8() << 8) | p.add(3).readU8();
    const parts = [];
    for (let i = 0; i < 8; i++) {
      parts.push(((p.add(8 + 2 * i).readU8() << 8) |
                  p.add(9 + 2 * i).readU8()).toString(16));
    }
    const ip = parts.join(":");
    return {family: "ipv6", ip, host: ip, port};
  }
  return {family: "other:" + fam};
}
const hooks = [
  ["kernel32.dll", "CreateProcessW", "process", a => ({
    image: wstr(a[0]), cmdline: wstr(a[1])})],
  ["kernel32.dll", "CreateRemoteThread", "process", a => ({
    target_process_handle: hex(a[0]), start_address: hex(a[3])})],
  ["kernel32.dll", "CreateFileW", "file", a => ({
    path: wstr(a[0]), desired_access: hex(a[1])})],
  ["kernel32.dll", "WriteFile", "file", a => ({
    handle: hex(a[0]), bytes: a[2].toInt32()})],
  ["kernel32.dll", "VirtualAlloc", "memory", a => ({
    address: hex(a[0]), size: a[1].toInt32(), protect: hex(a[3])})],
  ["kernel32.dll", "VirtualProtect", "memory", a => ({
    address: hex(a[0]), size: a[1].toInt32(), new_protect: hex(a[2])})],
  ["advapi32.dll", "RegSetValueExW", "registry", a => ({
    key_handle: hex(a[0]), name: wstr(a[1])})],
  ["advapi32.dll", "RegCreateKeyExW", "registry", a => ({
    parent_key_handle: hex(a[0]), key: wstr(a[1])})],
  ["ws2_32.dll", "connect", "network", a => sockaddr(a[1])],
  ["ws2_32.dll", "send", "network", a => ({bytes: a[2].toInt32()})],
];
let attached = 0; const failed = [];
for (const [mod, fn, category, decode] of hooks) {
  try {
    const addr = Module.findExportByName(mod, fn);
    if (addr === null) { failed.push(fn); continue; }
    Interceptor.attach(addr, {
      onEnter(args) {
        let decoded = {}; let err = null;
        try { decoded = decode(args); } catch (e) { err = String(e); }
        const msg = {category, operation: fn, ts: Date.now() / 1000,
                     args: decoded};
        if (err !== null) {
          msg.note = "argument decode failed: " + err;
        }
        send(msg);
      }
    });
    attached++;
  } catch (e) { failed.push(fn); }
}
send({category: "agent", operation: "hook_summary",
      args: {attached, failed},
      limitation: "hook coverage is partial; failed or absent exports " +
                  "are not observed. Registry key handles are not resolved " +
                  "to full key paths; only the value name or subkey is " +
                  "recorded."});
"""


class CollectorError(Exception):
    """The collector could not attach or stream; the run must record
    failure, not pretend to collect."""


class FridaCollector:
    def __init__(self, address: str, guest_sample_path: str,
                 script: str = FRIDA_AGENT_SCRIPT):
        self.address = address
        self.guest_sample_path = guest_sample_path
        self.script = script
        self._device = None
        self._session = None
        self._pid: int | None = None

    def start(self, on_event: Callable[[dict[str, Any]], None]) -> None:
        if not self.address:
            raise CollectorError(
                "no frida_address in the VM profile; the collector cannot "
                "reach a frida-server inside the guest")
        try:
            import frida  # optional dependency
        except ImportError as exc:
            raise CollectorError(
                "frida is not installed (pip install malhound[dynamic]); "
                "runtime collection is unavailable") from exc
        try:
            self._device = frida.get_device_manager().add_remote_device(
                self.address)
            self._pid = self._device.spawn([self.guest_sample_path])
            self._session = self._device.attach(self._pid)
            script = self._session.create_script(self.script)

            def on_message(message, _data):
                if message.get("type") == "send":
                    payload = message.get("payload")
                    if isinstance(payload, dict):
                        on_event(payload)
                elif message.get("type") == "error":
                    on_event({"category": "agent",
                              "operation": "script_error",
                              "status": "error",
                              "args": {"description":
                                       message.get("description", "")}})

            script.on("message", on_message)
            script.load()
            self._device.resume(self._pid)
        except CollectorError:
            raise
        except Exception as exc:
            raise CollectorError(f"collector failed to attach: {exc}") from exc

    def stop(self) -> None:
        try:
            if self._device is not None and self._pid is not None:
                self._device.kill(self._pid)
        except Exception:
            pass  # the guest dies with the VM anyway; nothing to hide
        try:
            if self._session is not None:
                self._session.detach()
        except Exception:
            pass

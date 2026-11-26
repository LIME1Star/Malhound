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
const hooks = [
  ["kernel32.dll", "CreateProcessW", "process"],
  ["kernel32.dll", "CreateRemoteThread", "process"],
  ["kernel32.dll", "CreateFileW", "file"],
  ["kernel32.dll", "WriteFile", "file"],
  ["kernel32.dll", "VirtualAlloc", "memory"],
  ["kernel32.dll", "VirtualProtect", "memory"],
  ["advapi32.dll", "RegSetValueExW", "registry"],
  ["advapi32.dll", "RegCreateKeyExW", "registry"],
  ["ws2_32.dll", "connect", "network"],
  ["ws2_32.dll", "send", "network"],
];
let attached = 0; const failed = [];
for (const [mod, fn, category] of hooks) {
  try {
    const addr = Module.findExportByName(mod, fn);
    if (addr === null) { failed.push(fn); continue; }
    Interceptor.attach(addr, {
      onEnter(args) {
        send({category, operation: fn, ts: Date.now() / 1000,
              note: "arguments not decoded in this build"});
      }
    });
    attached++;
  } catch (e) { failed.push(fn); }
}
send({category: "agent", operation: "hook_summary",
      args: {attached, failed},
      limitation: "hook coverage is partial; failed or absent exports " +
                  "are not observed"});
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

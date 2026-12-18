"""Linux (ELF/.deb) analysis switch.

MALHOUND supports Linux binaries: ELF and .deb analysis is ON by default
since Dec 18, 2026, because that is the point of the feature - a user on
Linux imports a Linux binary and gets an analysis, not a refusal.

The analysis is still the least proven part of the tool: ELF64 x86-64 is
the covered slice, function boundaries come from declared symbols and
call targets (no recursive CFG), and it has no hostile-input corpus. That
is reported as an experimental-quality stage in the claims audit and in
the report; it is not a reason to hide the feature.

Opt out with MALHOUND_EXPERIMENTAL_ELF=0 (or pass
"experimental_elf": false in an action payload) to get the old refusal
with a structured message (STA-006) instead of an analysis.
"""
from __future__ import annotations

import os
from typing import Any

ENV_VAR = "MALHOUND_EXPERIMENTAL_ELF"

DECLINED = {
    "status": "declined",
    "reason": "experimental_elf_disabled",
    "note": "ELF/.deb analysis is turned off for this run. It is on by "
            "default; remove MALHOUND_EXPERIMENTAL_ELF=0 (or "
            "\"experimental_elf\": false) to enable it.",
}

_OFF_VALUES = {"0", "false", "no", "off"}


def elf_enabled(payload: dict[str, Any] | None = None) -> bool:
    """Explicit payload value wins; otherwise the env var; default on."""
    if payload and payload.get("experimental_elf") is not None:
        return bool(payload["experimental_elf"])
    return os.environ.get(ENV_VAR, "1").strip().lower() not in _OFF_VALUES

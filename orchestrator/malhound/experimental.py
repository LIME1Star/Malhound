"""Linux (ELF/.deb) analysis switch.

ELF and .deb analysis is on by default since Dec 18, 2026. Coverage is
ELF64 x86-64; function boundaries come from declared symbols and call
targets rather than a recursive CFG, and there is no hostile-input
corpus, so the stage is reported as experimental quality.

MALHOUND_EXPERIMENTAL_ELF=0, or "experimental_elf": false in an action
payload, restores the refusal with a structured STA-006 message.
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

"""Experimental features behind an explicit opt-in (C-11, audit §14 X1).

ELF and .deb analysis is outside the v1.0 product scope (Windows
x86/x64 PE). The audit did not inspect it, it has no hostile-input
corpus, and it is excluded from release gates and the product
description. It stays in the tree behind this flag: set
MALHOUND_EXPERIMENTAL_ELF=1 (or pass "experimental_elf": true in an
action payload) to enable it. With the flag off, ELF/.deb input is
declined with a structured message (STA-006), never silently analysed.
"""
from __future__ import annotations

import os
from typing import Any

ENV_VAR = "MALHOUND_EXPERIMENTAL_ELF"

DECLINED = {
    "status": "declined",
    "reason": "experimental_elf_disabled",
    "note": "ELF/.deb analysis is experimental and disabled by default "
            "(outside the v1.0 Windows-PE scope). Enable it with "
            "MALHOUND_EXPERIMENTAL_ELF=1 or payload "
            "\"experimental_elf\": true.",
}


def elf_enabled(payload: dict[str, Any] | None = None) -> bool:
    if payload and payload.get("experimental_elf"):
        return True
    return os.environ.get(ENV_VAR) == "1"

"""Where bundled resources (rules) live: next to the source tree in a
checkout, under PyInstaller's extraction dir in the frozen sidecar. The
frozen build used a repo-relative path that does not exist there and so
shipped with zero rules (MH-008)."""
from __future__ import annotations

import sys
from pathlib import Path


def resource_root() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parents[2]

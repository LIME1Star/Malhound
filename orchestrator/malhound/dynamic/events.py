"""Runtime event normalization (PRD 10.2/10.3).

Raw collector messages (Frida agent sends) become runtime_events rows.
Every event carries a collection status - collected, partial or error -
so the timeline can show instrumentation limits instead of implying
visibility. Unknown or malformed messages are stored as error events,
never dropped silently and never presented as observed behavior.
"""
from __future__ import annotations

import json
import time
from typing import Any

CATEGORIES = {
    "process", "file", "registry", "memory", "network", "thread",
    "module", "api", "agent",
}


def normalize(raw: dict[str, Any]) -> dict[str, Any]:
    """One raw collector message -> one normalized event dict ready for
    Store.add_runtime_event. Never raises; bad input becomes an
    error-status event describing the problem."""
    if not isinstance(raw, dict):
        return {
            "ts": time.time(), "process": None, "thread": None,
            "category": "agent", "operation": "malformed_message",
            "args": json.dumps({"received_type": type(raw).__name__}),
            "result": None, "source": "frida", "status": "error",
        }
    category = raw.get("category")
    if category not in CATEGORIES:
        category = "api"
    status = raw.get("status", "collected")
    if status not in ("collected", "partial", "error"):
        status = "collected"
    args = raw.get("args", {})
    if not isinstance(args, (dict, list)):
        args = {"raw": str(args)}
    if "note" in raw and isinstance(raw["note"], str):
        args = {**args, "note": raw["note"]} if isinstance(args, dict) else args
        status = status if status != "collected" else "partial"
    if "limitation" in raw and isinstance(raw["limitation"], str):
        if isinstance(args, dict):
            args = {**args, "limitation": raw["limitation"]}
        status = "partial"
    operation = raw.get("operation")
    if not isinstance(operation, str) or not operation:
        return {
            "ts": time.time(), "process": raw.get("process"),
            "thread": None, "category": "api",
            "operation": "malformed_event",
            "args": json.dumps({"raw": str(raw)[:300]}),
            "result": None, "source": "frida", "status": "error",
        }
    ts = raw.get("ts")
    try:
        ts = float(ts)
    except (TypeError, ValueError):
        ts = time.time()
        status = "partial"
    return {
        "ts": ts,
        "process": raw.get("process"),
        "thread": str(raw["thread"]) if raw.get("thread") is not None else None,
        "category": category,
        "operation": operation,
        "args": json.dumps(args),
        "result": str(raw["result"]) if raw.get("result") is not None else None,
        "source": str(raw.get("source", "frida")),
        "status": status,
    }

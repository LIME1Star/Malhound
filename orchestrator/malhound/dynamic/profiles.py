"""Analyst-owned VM profiles (PRD 10).

MALHOUND does not ship, create or manage a VM. The analyst brings their
own VirtualBox guest, prepares it (guest additions, isolation settings,
frida-server, clean snapshot), and registers it here. A profile holds
everything needed to verify and drive that guest EXCEPT the guest
password, which is never persisted - it is supplied per preflight/run.

Profiles live in <data>/vm_profiles.json, one object per VM name.
"""
from __future__ import annotations

import json
from typing import Any

from ..db import Store
from .vm import VMProfile

_FIELDS = ("name", "clean_snapshot", "guest_user", "frida_address",
           "allow_contained_network")


def _path(store: Store):
    return store.root / "vm_profiles.json"


def _load(store: Store) -> dict[str, dict[str, Any]]:
    p = _path(store)
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def list_profiles(store: Store) -> list[dict[str, Any]]:
    return [_public(v) for v in _load(store).values()]


def _public(d: dict[str, Any]) -> dict[str, Any]:
    return {k: d.get(k) for k in _FIELDS}


def save_profile(store: Store, data: dict[str, Any]) -> dict[str, Any]:
    name = str(data.get("name") or "").strip()
    if not name:
        raise ValueError("profile name is required")
    profiles = _load(store)
    profiles[name] = {
        "name": name,
        "clean_snapshot": str(data.get("clean_snapshot") or "clean"),
        "guest_user": str(data.get("guest_user") or ""),
        "frida_address": str(data.get("frida_address") or ""),
        "allow_contained_network": bool(
            data.get("allow_contained_network", False)),
    }
    _path(store).write_text(json.dumps(profiles, indent=2), encoding="utf-8")
    return _public(profiles[name])


def delete_profile(store: Store, name: str) -> bool:
    profiles = _load(store)
    if name not in profiles:
        return False
    del profiles[name]
    _path(store).write_text(json.dumps(profiles, indent=2), encoding="utf-8")
    return True


def get_profile(store: Store, name: str, *,
                guest_password: str = "") -> VMProfile:
    """Resolve a stored profile to a VMProfile. Password comes from the
    caller each time; it is never read from or written to disk."""
    d = _load(store).get(name)
    if d is None:
        raise KeyError(f"no VM profile named '{name}'")
    return VMProfile(
        name=d["name"], clean_snapshot=d["clean_snapshot"],
        allow_contained_network=d["allow_contained_network"],
        guest_user=d["guest_user"], guest_password=guest_password,
        frida_address=d["frida_address"])

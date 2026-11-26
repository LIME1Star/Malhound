"""VM profile store tests (user-brings-own-VM, P2)."""
import pytest

from malhound.db import Store
from malhound.dynamic.profiles import (delete_profile, get_profile,
                                       list_profiles, save_profile)


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "data")
    yield s
    s.close()


def test_profile_roundtrip(store):
    save_profile(store, {"name": "win11-analysis",
                         "clean_snapshot": "clean",
                         "guest_user": "analyst",
                         "frida_address": "192.168.56.10:27042",
                         "allow_contained_network": True})
    profiles = list_profiles(store)
    assert len(profiles) == 1
    p = profiles[0]
    assert p["name"] == "win11-analysis"
    assert p["frida_address"] == "192.168.56.10:27042"
    assert p["allow_contained_network"] is True


def test_profile_password_is_never_persisted(store):
    save_profile(store, {"name": "vm", "guest_user": "u",
                         "guest_password": "s3cret"})
    raw = (store.root / "vm_profiles.json").read_text()
    assert "s3cret" not in raw
    assert "guest_password" not in list_profiles(store)[0]


def test_get_profile_requires_name(store):
    save_profile(store, {"name": "vm", "guest_user": "u"})
    profile = get_profile(store, "vm", guest_password="pw")
    assert profile.guest_password == "pw"
    assert profile.clean_snapshot == "clean"
    with pytest.raises(KeyError):
        get_profile(store, "nope")


def test_save_requires_name(store):
    with pytest.raises(ValueError):
        save_profile(store, {"name": ""})


def test_delete_profile(store):
    save_profile(store, {"name": "vm"})
    assert delete_profile(store, "vm") is True
    assert list_profiles(store) == []
    assert delete_profile(store, "vm") is False


def test_save_overwrites_same_name(store):
    save_profile(store, {"name": "vm", "guest_user": "a"})
    save_profile(store, {"name": "vm", "guest_user": "b",
                         "clean_snapshot": "baseline"})
    profiles = list_profiles(store)
    assert len(profiles) == 1
    assert profiles[0]["guest_user"] == "b"
    assert profiles[0]["clean_snapshot"] == "baseline"

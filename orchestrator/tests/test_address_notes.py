"""Address-anchored analyst notes/labels/bookmarks (P7)."""
import pytest

from malhound.db import Store


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "data")
    yield s
    s.close()


def test_set_and_list(store):
    store.set_address_note(1, "0x401000", "comment", "decryption loop")
    store.set_address_note(1, "0x401000", "label", "decode_loop")
    store.set_address_note(1, "0x402050", "bookmark", "interesting")
    notes = store.address_notes_for(1)
    assert len(notes) == 3
    by_kind = {n["kind"]: n["body"] for n in notes}
    assert by_kind == {"comment": "decryption loop",
                       "label": "decode_loop", "bookmark": "interesting"}


def test_replace_same_address_kind(store):
    store.set_address_note(1, "0x401000", "comment", "first")
    store.set_address_note(1, "0x401000", "comment", "corrected")
    notes = store.address_notes_for(1)
    assert len(notes) == 1
    assert notes[0]["body"] == "corrected"


def test_empty_body_deletes(store):
    store.set_address_note(1, "0x401000", "comment", "mistake")
    store.set_address_note(1, "0x401000", "comment", "")
    assert store.address_notes_for(1) == []


def test_kind_validation(store):
    with pytest.raises(AssertionError):
        store.set_address_note(1, "0x401000", "nonsense", "x")


def test_samples_are_isolated(store):
    store.set_address_note(1, "0x401000", "comment", "sample one")
    store.set_address_note(2, "0x401000", "comment", "sample two")
    assert store.address_notes_for(1)[0]["body"] == "sample one"
    assert store.address_notes_for(2)[0]["body"] == "sample two"

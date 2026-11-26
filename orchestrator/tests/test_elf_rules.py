import os
import pytest
from malhound.analysis.elf_analysis import run_elf_rules
from malhound.db import Store


def _run(tmp_path, imports, blob, stripped=False):
    store = Store(tmp_path / "d")
    inv = store.create_investigation("r")
    from malhound.samples import import_sample
    f = tmp_path / "x.bin"
    f.write_bytes(b"\x7fELF" + b"\0" * 60)
    sid = import_sample(store, inv, f)
    elf = {"imports": [{"name": n} for n in imports], "sections": [],
           "stripped": stripped}
    r = run_elf_rules(store, sid, blob, elf)
    store.close()
    return {c["capability"] for c in r["capabilities"]}, r


def test_client_and_listener_need_all_their_imports(tmp_path):
    caps, r = _run(tmp_path, ["socket", "connect", "send"], b"")
    assert "network client indicator" in caps
    assert "network listener indicator" not in caps
    caps, _ = _run(tmp_path, ["socket", "bind", "listen", "accept"], b"")
    assert "network listener indicator" in caps
    assert "network client indicator" not in caps


def test_string_rules_fire_and_benign_strings_do_not(tmp_path):
    blob = b"\0/etc/rc.local\0crontab -l\0wget http://a\0M-SEARCH * HTTP/1.1\0"
    caps, _ = _run(tmp_path, [], blob)
    assert {"init script persistence indicator", "cron persistence indicator",
            "file download tool indicator",
            "SSDP discovery indicator"} <= caps
    caps, _ = _run(tmp_path, [], b"\0hello world\0nothing here at all\0")
    assert caps == set()


def test_process_enumeration_needs_proc_string_and_dir_walk(tmp_path):
    caps, _ = _run(tmp_path, ["opendir", "readdir"], b"\0/proc/\0")
    assert "process enumeration indicator" in caps
    caps, _ = _run(tmp_path, ["opendir", "readdir"], b"\0/tmp/\0")
    assert "process enumeration indicator" not in caps


def test_stripped_flag_and_honest_yara_note(tmp_path):
    caps, r = _run(tmp_path, [], b"", stripped=True)
    assert "stripped binary" in caps and r["rules_loaded"] >= 15


@pytest.mark.skipif(not os.path.exists("/bin/ls"), reason="no system ELF")
def test_plain_system_binary_is_not_flagged_as_network_or_persistence(tmp_path):
    from malhound.elf import parse_elf
    data = open("/bin/ls", "rb").read()
    store = Store(tmp_path / "d")
    inv = store.create_investigation("r")
    from malhound.samples import import_sample
    f = tmp_path / "ls"
    f.write_bytes(data)
    sid = import_sample(store, inv, f)
    r = run_elf_rules(store, sid, data, parse_elf(data))
    names = {c["capability"] for c in r["capabilities"]}
    assert not names & {"network client indicator",
                        "network listener indicator",
                        "cron persistence indicator",
                        "init script persistence indicator"}, names

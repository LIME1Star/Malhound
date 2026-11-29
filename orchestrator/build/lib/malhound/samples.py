"""Sample import and management.

Import invariants (PRD sections 7 and 16):
  - importing NEVER executes the sample;
  - the original file is copied into the sample store and made read-only;
  - SHA-256 is the primary identifier; MD5 and SHA-1 are also recorded;
  - duplicates are detected by SHA-256 within the investigation.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
from pathlib import Path
from typing import BinaryIO

from .db import Store


def hash_stream(f: BinaryIO) -> dict[str, str]:
    h256, h1, hmd5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    while True:
        chunk = f.read(1 << 20)
        if not chunk:
            break
        h256.update(chunk)
        h1.update(chunk)
        hmd5.update(chunk)
    return {"sha256": h256.hexdigest(), "sha1": h1.hexdigest(),
            "md5": hmd5.hexdigest()}


class DuplicateSampleError(Exception):
    def __init__(self, existing_sample_id: int, sha256: str):
        super().__init__(
            f"sample with sha256 {sha256} already exists in this investigation "
            f"(sample id {existing_sample_id})")
        self.existing_sample_id = existing_sample_id
        self.sha256 = sha256


# A sample is adversarial input: its size bounds every downstream
# stage's cost (MH1-SEC-001, section 12.2). 256 MiB initial budget,
# analyst-configurable; a refused file is never stored.
DEFAULT_MAX_SAMPLE_BYTES = 256 << 20


def max_sample_bytes() -> int:
    raw = os.environ.get("MALHOUND_MAX_SAMPLE_BYTES", "")
    try:
        v = int(raw)
        return v if v > 0 else DEFAULT_MAX_SAMPLE_BYTES
    except ValueError:
        return DEFAULT_MAX_SAMPLE_BYTES


class SampleTooLargeError(Exception):
    def __init__(self, size: int, cap: int):
        super().__init__(
            f"sample is {size} bytes, over the import size budget of "
            f"{cap} bytes (MALHOUND_MAX_SAMPLE_BYTES); the file was not "
            f"stored")
        self.size = size
        self.cap = cap


def detect_type(path: str | Path) -> str:
    """Type from file magic, never from the file name. Magic only says
    what the file claims to be, not that it is well formed."""
    with Path(path).open("rb") as f:
        head = f.read(24)
    if head[:8] == b"!<arch>\n" and head[8:21] == b"debian-binary":
        return "deb"
    if head[:2] == b"MZ":
        return "pe"
    if head[:4] == b"\x7fELF":
        return "elf"
    return "unknown"


def import_sample(store: Store, inv_id: int, src_path: str | Path,
                  file_name: str | None = None) -> int:
    """Import a sample into an investigation. Read-only with respect to the
    source; returns the new sample id. Raises DuplicateSampleError when the
    same SHA-256 is already present in this investigation."""
    src = Path(src_path)
    if not src.is_file():
        raise FileNotFoundError(src)

    cap = max_sample_bytes()
    size = src.stat().st_size
    if size > cap:
        raise SampleTooLargeError(size, cap)

    with src.open("rb") as f:
        hashes = hash_stream(f)

    existing = store.find_sample_by_hash(inv_id, hashes["sha256"])
    if existing:
        raise DuplicateSampleError(existing["id"], hashes["sha256"])

    name = file_name or src.name
    detected = detect_type(src)

    dest = store.root / "samples" / hashes["sha256"]
    if dest.exists():
        # Same SHA-256 already preserved for another investigation: reuse the
        # immutable artifact instead of overwriting it.
        if hash_stream(dest.open("rb"))["sha256"] != hashes["sha256"]:
            raise RuntimeError(f"sample store corruption at {dest}")
    else:
        shutil.copyfile(src, dest)
        # Originals are immutable artifacts.
        os.chmod(dest, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)

    return store.add_sample(
        inv_id, sha256=hashes["sha256"], md5=hashes["md5"], sha1=hashes["sha1"],
        size=size, file_name=name, stored_path=str(dest),
        detected_type=detected)


def sample_bytes(store: Store, sample_id: int) -> bytes:
    s = store.get_sample(sample_id)
    if not s:
        raise KeyError(f"no sample {sample_id}")
    return Path(s["stored_path"]).read_bytes()

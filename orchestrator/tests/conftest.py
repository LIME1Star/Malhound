"""Suite-wide fixtures.

ELF/.deb analysis is on by default since Dec 18, 2026. The suite pins the
flag on so the ELF/.deb coverage keeps running; tests/test_experimental.py
clears it to check the opt-out.
"""
import os

os.environ.setdefault("MALHOUND_EXPERIMENTAL_ELF", "1")

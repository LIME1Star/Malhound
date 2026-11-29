"""Suite-wide fixtures.

ELF/.deb analysis is experimental and off by default (C-11). The suite
enables it so the ELF/.deb coverage keeps running; tests/test_experimental.py
clears the flag to pin the default-off behaviour.
"""
import os

os.environ.setdefault("MALHOUND_EXPERIMENTAL_ELF", "1")

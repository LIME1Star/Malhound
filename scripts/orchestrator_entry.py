#!/usr/bin/env python3
"""Frozen-binary entry point (P4).

PyInstaller must not freeze malhound/cli.py directly: as the top-level
script it runs outside the malhound package and its relative imports
fail in the frozen binary ("attempted relative import with no known
parent package" - CI windows-build, run 45754851643). This wrapper
imports the package properly and hands over argv.
"""
from malhound.cli import main

if __name__ == "__main__":
    raise SystemExit(main())

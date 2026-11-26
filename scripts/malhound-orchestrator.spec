# PyInstaller spec for the malhound-orchestrator sidecar (P4 packaging).
# Produces a single-file binary that the Tauri shell spawns in serve mode.
# Tauri expects the file name to carry the Rust target triple, e.g.:
#   malhound-orchestrator-x86_64-pc-windows-msvc.exe
# The build script (scripts/build-sidecar.sh / CI) renames the output.
#
# Honest status: exercised only through PyInstaller's documented options;
# the frozen binary itself has not been smoke-tested on this host (the
# smoke test runs in CI on Windows - .github/workflows/windows-build.yml).

import sys

block_cipher = None

a = Analysis(
    ["../orchestrator/malhound/cli.py"],
    pathex=["../orchestrator"],
    binaries=[],
    datas=[],
    hiddenimports=[
        "yaml",
        "unicorn",
        "capstone",
        # frida is imported lazily by dynamic.agent and only needed on the
        # analysis host; it is intentionally NOT bundled.
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=["frida", "tkinter", "matplotlib", "numpy", "pandas"],
    cipher=block_cipher,
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="malhound-orchestrator",
    debug=False,
    strip=False,
    upx=False,
    console=True,
)

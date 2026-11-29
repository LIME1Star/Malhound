# PyInstaller spec for the malhound-orchestrator sidecar (P4 packaging).
# Produces a single-file binary that the Tauri shell spawns in serve mode.
# Tauri expects the file name to carry the Rust target triple, e.g.:
#   malhound-orchestrator-x86_64-pc-windows-msvc.exe
# The build script (scripts/build-sidecar.sh / CI) renames the output.
#
# Honest status: exercised only through PyInstaller's documented options;
# the frozen binary itself has not been smoke-tested on this host (the
# smoke test runs in CI on Windows - .github/workflows/windows-build.yml).

import os
import sys

import glob as _glob
import importlib.util as _ilu

block_cipher = None


def _native_libs(pkg):
    """Shared libraries shipped inside an installed package (loaded via
    ctypes at runtime, so static analysis never sees them).
    collect_dynamic_libs misses versioned names like libunicorn.so.2,
    so glob the package tree directly."""
    spec = _ilu.find_spec(pkg)
    if spec is None or not spec.origin:
        return []
    root = os.path.dirname(spec.origin)
    out = []
    for pat in ("*.so*", "*.dll", "*.dylib"):
        for f in _glob.glob(os.path.join(root, "**", pat),
                            recursive=True):
            rel = os.path.relpath(os.path.dirname(f), root)
            out.append((f, os.path.join(pkg, rel)))
    return out

# Anchor every path to this spec's directory: PyInstaller resolves
# pathex against the invocation cwd, which differs between local runs
# and CI (frozen binary reported "No module named 'malhound'").
SPEC_DIR = os.path.abspath(SPECPATH)  # SPECPATH is the spec file's directory

a = Analysis(
    # Entry is the wrapper, not cli.py itself: freezing cli.py as the
    # top-level script breaks its relative imports in the frozen binary.
    [os.path.join(SPEC_DIR, "orchestrator_entry.py")],
    pathex=[os.path.normpath(os.path.join(SPEC_DIR, "..", "orchestrator"))],
    # unicorn and capstone load their native libraries dynamically at
    # runtime, which static analysis cannot see; collect them
    # explicitly or the frozen binary dies with "Failed to load the
    # Unicorn dynamic library".
    binaries=_native_libs("unicorn") + _native_libs("capstone"),
    # Rules are read at runtime from resource_root() (sys._MEIPASS when
    # frozen). Without this the installer shipped zero rules (MH-008).
    datas=[(os.path.normpath(os.path.join(SPEC_DIR, "..", "orchestrator", "malhound", "rules")),
            "rules")],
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

# Arch Linux packaging

Status: **recipe unverified end to end.** The package contents, the pacman
install and the native launch were verified by hand on Arch; `makepkg` itself
could not complete in the verification environment (see below). Do not read
this file as an Arch support claim.

## Recipe

`PKGBUILD` builds everything from source: the C17 core (cmake), the
PyInstaller sidecar, the React frontend and the Tauri shell
(`tauri build --no-bundle`). It installs:

    /usr/bin/malhound
    /usr/bin/malhound-orchestrator
    /usr/lib/malhound/core/libmalhoundcore.so
    /usr/lib/malhound/THIRD-PARTY-NOTICES.txt
    /usr/share/applications/malhound.desktop
    /usr/share/icons/hicolor/.../malhound.png

`options=('!strip')` is required: stripping the PyInstaller sidecar corrupts
its embedded archive. The core ships under `/usr/lib/malhound/core/`, which is
one of the locations `malhound.core` searches for a frozen executable.

## What was verified by hand (archlinux:latest, unprivileged)

gcc 16.2.1, cmake 4.5.1, node 26.15.0, python 3.14.10, webkit2gtk-4.1 2.54.5,
rustc 1.100.1. Toolchain installed with
`pacman -Sy --noconfirm --disable-sandbox` then the usual build packages.
Core + ctest 1/1, sidecar freeze + 10/10 smoke test, license gate, frontend
build and `tauri build` all ran. A package assembled from those artifacts
installed with `pacman -U` and the installed `/usr/bin/malhound` launched and
rendered under Xvfb.

## Why makepkg did not complete here

Both are limits of the verification sandbox (an unprivileged user namespace
with a single ID mapping), not of the recipe:

1. `makepkg` refuses to run as root, so it was run as uid 1000. In that
   environment `build()` fails at `python -m venv` with
   `FileNotFoundError: '/dev/null'`: device nodes cannot be created inside the
   namespace, and disabling bubblewrap does not change it.
2. With a no-op `build()`, `makepkg` fails entering fakeroot:
   `fakeroot: FAKEROOTKEY set to ... nested operation not yet supported`.

A normal container or runner with a real non-root user has neither problem;
`.github/workflows/arch-package.yml` is that path and is the check that should
promote this recipe from unverified.

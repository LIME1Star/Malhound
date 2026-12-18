#!/usr/bin/env bash
# Embed AppImage update information, and produce the .zsync that goes with it.
#
# Tauri's AppImage bundler writes an AppImage that carries no update
# information, so AppImageUpdate (and the AppImage catalog's automated check)
# has nothing to update from. This re-packs the built AppImage with
# appimagetool -u, which writes the update information into the runtime
# (.upd_info) and emits the .zsync delta file next to the new AppImage.
#
# The update information uses the gh-releases-zsync transport:
#   gh-releases-zsync|<owner>|<repo>|<tag>|<asset>.zsync
# "latest" resolves to the newest GitHub release, and the asset field may be
# a glob, so a build looks for the .zsync published beside the newest
# AppImage instead of one hard-coded file name.
#
# Usage: embed_appimage_update_info.sh <built.AppImage> [output.AppImage]
#   The output defaults to the input path: the bundle is replaced in place
#   under the same file name, so the launch check and the artifact upload
#   cover the re-packed file.
#
# Environment overrides: APPIMAGE_UPDATE_OWNER, APPIMAGE_UPDATE_REPO,
# APPIMAGE_UPDATE_TAG, APPIMAGE_UPDATE_FILE.
#
# Exit 0 only if the new AppImage contains the update information and the
# .zsync exists and is non-empty.
set -euo pipefail

APP="${1:?usage: embed_appimage_update_info.sh <built.AppImage> [output.AppImage]}"
OUT="${2:-$APP}"

OWNER="${APPIMAGE_UPDATE_OWNER:-LIME1Star}"
REPO="${APPIMAGE_UPDATE_REPO:-Malhound}"
TAG="${APPIMAGE_UPDATE_TAG:-latest}"
ASSET="${APPIMAGE_UPDATE_FILE:-MALHOUND_*_amd64.AppImage.zsync}"
UPDATE_INFO="gh-releases-zsync|${OWNER}|${REPO}|${TAG}|${ASSET}"

TOOL_URL="${APPIMAGETOOL_URL:-https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage}"

[ -f "$APP" ] || { echo "no such AppImage: $APP" >&2; exit 1; }
# Everything below changes directory, so the input is pinned to an absolute
# path first; CI passes the bundle path relative to the checkout.
APP_ABS="$(cd "$(dirname "$APP")" && pwd)/$(basename "$APP")"
chmod +x "$APP_ABS"

umask 022
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== update information: $UPDATE_INFO"

# The type-2 runtime handles --appimage-extract itself, so this needs no FUSE.
( cd "$WORK" && "$APP_ABS" --appimage-extract >/dev/null )
[ -d "$WORK/squashfs-root" ] || { echo "extract produced no squashfs-root" >&2; exit 1; }
[ -x "$WORK/squashfs-root/AppRun" ] || { echo "extracted AppDir has no executable AppRun" >&2; exit 1; }

# The type-2 runtime extracts into a directory it creates 0700, and
# appimagetool refuses to package an AppDir that other users cannot read.
# An AppImage is run by whoever downloads it, so this is the mode it wants.
chmod -R a+rX "$WORK/squashfs-root"
chmod a+rx "$WORK/squashfs-root/AppRun"

if [ ! -x "$WORK/appimagetool" ]; then
  echo "== fetching appimagetool"
  curl -fsSL -o "$WORK/appimagetool" "$TOOL_URL"
  chmod +x "$WORK/appimagetool"
fi

# appimagetool writes the .zsync into its own working directory, named after
# the output file, so it is run from the output's directory: the .zsync has to
# sit beside the AppImage that gets published.
OUT_DIR="$(cd "$(dirname "$OUT")" && pwd)"
OUT_ABS="$OUT_DIR/$(basename "$OUT")"

# --appimage-extract-and-run keeps this working where FUSE is unavailable,
# which is also why the launch check in CI exists: the re-packed file has to
# still start.
echo "== re-packing with update information"
( cd "$OUT_DIR" && ARCH=x86_64 "$WORK/appimagetool" --appimage-extract-and-run \
    --no-appstream -u "$UPDATE_INFO" "$WORK/squashfs-root" "$OUT_ABS" )

ZSYNC="${OUT_ABS}.zsync"
[ -s "$ZSYNC" ] || { echo "appimagetool produced no .zsync next to $OUT" >&2; exit 1; }

if ! grep -a -q -F -- "$UPDATE_INFO" "$OUT_ABS"; then
  echo "the re-packed AppImage does not contain the update information string" >&2
  exit 1
fi

chmod +x "$OUT_ABS"
echo "== done"
ls -l "$OUT_ABS" "$ZSYNC"
echo "update information is embedded in .upd_info and read back above"

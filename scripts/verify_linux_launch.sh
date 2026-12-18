#!/usr/bin/env bash
# Prove a built Linux GUI binary starts, maps its window, and paints UI.
#
# "The package installs" and "the AppImage runs" are only half a claim: a
# binary that exits before drawing a window, or draws an empty one, would
# satisfy either. This starts a private X server, launches the binary
# against it, waits for a window whose title matches, screenshots that
# window and fails if it is a flat colour (nothing painted).
#
# Usage: verify_linux_launch.sh <executable> [window-title-regex]
# Exit 0 only if a matching window was mapped and painted.
set -uo pipefail

APP="${1:?usage: verify_linux_launch.sh <executable> [window-title-regex]}"
TITLE="${2:-MALHOUND}"
WAIT="${LAUNCH_TIMEOUT:-120}"
SETTLE="${LAUNCH_SETTLE:-15}"
SHOT="${LAUNCH_SCREENSHOT:-/tmp/malhound-launch.png}"
LOG="${LAUNCH_LOG:-/tmp/malhound-launch.log}"
DISP="${LAUNCH_DISPLAY:-:99}"

export DISPLAY="$DISP"
# WebKitGTK composites through GL by default and paints nothing on a bare X
# server with no GPU; software compositing is what makes the window show its
# real content here.
export WEBKIT_DISABLE_COMPOSITING_MODE="${WEBKIT_DISABLE_COMPOSITING_MODE:-1}"
export LIBGL_ALWAYS_SOFTWARE="${LIBGL_ALWAYS_SOFTWARE:-1}"
rm -f "$SHOT" "$LOG"

Xvfb "$DISP" -screen 0 1600x1000x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &
XVFB_PID=$!
trap 'kill $XVFB_PID ${APP_PID:-} 2>/dev/null' EXIT
sleep 2

# webkit2gtk wants a session bus; dbus-run-session gives one without needing
# a system bus in the container.
if command -v dbus-run-session >/dev/null 2>&1; then
  dbus-run-session -- "$APP" >"$LOG" 2>&1 &
else
  "$APP" >"$LOG" 2>&1 &
fi
APP_PID=$!

FOUND=""
for i in $(seq 1 "$WAIT"); do
  if ! kill -0 "$APP_PID" 2>/dev/null; then
    echo "FAIL: the process exited before mapping a window (after ${i}s)"
    echo "--- log ---"; tail -40 "$LOG"; exit 1
  fi
  FOUND=$(xdotool search --name "$TITLE" 2>/dev/null | tail -1)
  [ -n "$FOUND" ] && break
  sleep 1
done

if [ -z "$FOUND" ]; then
  echo "FAIL: no window matching '$TITLE' after ${WAIT}s"
  echo "--- log ---"; tail -60 "$LOG"; exit 1
fi
echo "window mapped after ${i}s (window id $FOUND)"

# Give the webview time to load and paint before judging the pixels.
sleep "$SETTLE"

# Capture the whole screen, then cut the window out of it. Capturing the
# window directly needs a window-id argument that not every ImageMagick
# build accepts, so the crop is the portable route.
ROOT=/tmp/launch-root.png
if ! scrot -o "$ROOT" 2>/dev/null && ! import -window root "$ROOT" 2>/dev/null; then
  echo "FAIL: could not capture the screen (neither scrot nor import worked)"
  exit 1
fi
eval "$(xdotool getwindowgeometry --shell "$FOUND")"
echo "window geometry ${WIDTH}x${HEIGHT}+${X}+${Y}"
if command -v magick >/dev/null 2>&1; then
  magick "$ROOT" -crop "${WIDTH}x${HEIGHT}+${X}+${Y}" +repage "$SHOT"
else
  convert "$ROOT" -crop "${WIDTH}x${HEIGHT}+${X}+${Y}" +repage "$SHOT"
fi
STDDEV=$(identify -format '%[standard-deviation]' "$SHOT" 2>/dev/null | cut -d. -f1)
echo "screenshot: $SHOT ($(stat -c%s "$SHOT") B, standard deviation ${STDDEV:-unknown})"
echo "--- log (first 20 lines) ---"; head -20 "$LOG"

# A window that never painted is a flat colour: standard deviation 0.
if [ -z "${STDDEV:-}" ]; then
  echo "FAIL: could not measure the screenshot"
  exit 1
fi
if [ "$STDDEV" -lt 100 ]; then
  echo "FAIL: the window mapped but painted nothing (flat colour)"
  exit 1
fi
echo "PASS: window mapped and painted"

#!/usr/bin/env bash
# Prove a built Linux GUI binary actually starts and maps a window.
#
# Used by the CI packaging jobs: "the package installs" and "the AppImage
# runs" are only half the claim, and a binary that exits before drawing a
# window would still satisfy either. This starts a private X server, launches
# the binary against it, waits for a window whose title matches, and leaves a
# screenshot behind as evidence.
#
# Usage: verify_linux_launch.sh <executable> [window-title-regex]
# Exit 0 only if a matching window was mapped.
set -uo pipefail

APP="${1:?usage: verify_linux_launch.sh <executable> [window-title-regex]}"
TITLE="${2:-MALHOUND}"
WAIT="${LAUNCH_TIMEOUT:-120}"
SHOT="${LAUNCH_SCREENSHOT:-/tmp/malhound-launch.png}"
LOG="${LAUNCH_LOG:-/tmp/malhound-launch.log}"
DISP=":99"

export DISPLAY="$DISP"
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
for _ in $(seq 1 "$WAIT"); do
  if ! kill -0 "$APP_PID" 2>/dev/null; then
    echo "FAIL: the process exited before mapping a window (waited ${_:-0}s)"
    echo "--- log ---"; tail -40 "$LOG"; exit 1
  fi
  FOUND=$(xdotool search --name "$TITLE" 2>/dev/null | head -1)
  if [ -n "$FOUND" ]; then
    echo "PASS: window mapped after ${_}s (window id $FOUND)"
    sleep 3
    import -window root "$SHOT" 2>/dev/null && echo "screenshot: $SHOT ($(stat -c%s "$SHOT") B)"
    echo "--- log (first 20 lines) ---"; head -20 "$LOG"
    exit 0
  fi
  sleep 1
done

echo "FAIL: no window matching '$TITLE' after ${WAIT}s"
echo "--- log ---"; tail -60 "$LOG"
exit 1

#!/bin/bash
# Lesson 2 lab: ask macOS for Screen Recording on behalf of Terminal.
# Only triggers the real prompt; you decide in System Settings. Never writes
# to a TCC database. Undo with lab/cleanup_screen_recording.sh.
set -euo pipefail

SYSDB="/Library/Application Support/com.apple.TCC/TCC.db"
LAB="$HOME/tccaudit-lab"
MARKER="$LAB/.screen-recording-planted"

if [ "$(id -u)" -eq 0 ]; then
    echo "refusing to run as root: run it as yourself, without sudo" >&2
    exit 1
fi

if ! existing=$(sqlite3 -readonly "$SYSDB" \
    "select count(*) from access where service = 'kTCCServiceScreenCapture' and client = 'com.apple.Terminal';" 2>&1); then
    echo "can't read the system TCC database: $existing" >&2
    echo "give Terminal Full Disk Access first (Lesson 1)" >&2
    exit 1
fi

if [ "$existing" != "0" ]; then
    echo "Terminal already has a Screen Recording entry, so this lab would" >&2
    echo "end by removing a grant you had before. Not planting." >&2
    exit 1
fi

mkdir -p "$LAB"
touch "$MARKER"
screencapture -x "$LAB/shot.png"

echo "Took $LAB/shot.png (probably just the desktop background for now)."
echo "Answer the prompt, then switch Terminal on in System Settings →"
echo "Privacy & Security → Screen & System Audio Recording, and reopen Terminal."
echo "Undo with: lab/cleanup_screen_recording.sh"

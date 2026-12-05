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

# The prompt and the grant go to the app this runs in. Cleanup resets only
# Apple's Terminal, so run it nowhere else (iTerm2, VS Code, ... would keep
# the grant).
if [ "${TERM_PROGRAM:-}" != "Apple_Terminal" ] &&
   [ "${__CFBundleIdentifier:-}" != "com.apple.Terminal" ]; then
    echo "run this from Apple's Terminal app: the grant goes to whichever" >&2
    echo "app runs it, and cleanup only resets Terminal's" >&2
    exit 1
fi

# Never reuse a folder (or a symlink to one) that might hold your own files.
if [ -e "$LAB" ] || [ -L "$LAB" ]; then
    echo "$LAB already exists; move it away first so the lab can't" >&2
    echo "overwrite or delete files that aren't its own" >&2
    exit 1
fi

# -batch -init /dev/null: no ~/.sqliterc settings or banner in the output.
# stderr is kept apart so an error can't be mistaken for the count.
if ! existing=$(sqlite3 -batch -init /dev/null -readonly "$SYSDB" \
    "select count(*) from access where service = 'kTCCServiceScreenCapture' and client = 'com.apple.Terminal';" \
    2>/dev/null); then
    echo "can't read the system TCC database: give Terminal Full Disk Access" >&2
    echo "first (Lesson 1)" >&2
    exit 1
fi

case "$existing" in
    0) ;;
    ''|*[!0-9]*)
        echo "unexpected answer from sqlite3: '$existing'; not planting" >&2
        exit 1 ;;
    *)
        echo "Terminal already has a Screen Recording entry, so this lab would" >&2
        echo "end by removing a grant you had before. Not planting." >&2
        exit 1 ;;
esac

mkdir "$LAB"
touch "$MARKER"
screencapture -x "$LAB/shot.png"

echo "Took $LAB/shot.png (probably just the desktop background for now)."
echo "Answer the prompt, then switch Terminal on in System Settings →"
echo "Privacy & Security → Screen & System Audio Recording, and reopen Terminal."
echo "Undo with: lab/cleanup_screen_recording.sh"

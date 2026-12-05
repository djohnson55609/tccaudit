#!/bin/bash
# Lesson 4 lab: make Terminal ask Finder for the startup disk's name, which
# triggers the "Terminal wants access to control Finder" prompt. The Apple
# Event only reads a name. Never writes to a TCC database. Undo with
# lab/cleanup_automation.sh.
set -euo pipefail

USERDB="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
LAB="$HOME/tccaudit-lab"
MARKER="$LAB/.automation-planted"

if [ "$(id -u)" -eq 0 ]; then
    echo "refusing to run as root: run it as yourself, without sudo" >&2
    exit 1
fi

# The grant goes to the app this runs in, and cleanup only handles Terminal's.
if [ "${TERM_PROGRAM:-}" != "Apple_Terminal" ] &&
   [ "${__CFBundleIdentifier:-}" != "com.apple.Terminal" ]; then
    echo "run this from Apple's Terminal app: the grant goes to whichever" >&2
    echo "app runs it, and cleanup only handles Terminal's" >&2
    exit 1
fi

# Never reuse a folder (or a symlink to one) that might hold your own files.
if [ -e "$LAB" ] || [ -L "$LAB" ]; then
    echo "$LAB already exists; move it away first so the lab can't" >&2
    echo "overwrite or delete files that aren't its own" >&2
    exit 1
fi

# -batch -init /dev/null: no ~/.sqliterc settings or banner in the output.
if ! existing=$(sqlite3 -batch -init /dev/null -readonly "$USERDB" \
    "select count(*) from access where service = 'kTCCServiceAppleEvents'
     and client = 'com.apple.Terminal'
     and indirect_object_identifier = 'com.apple.finder';" 2>/dev/null); then
    echo "can't read your TCC database: give Terminal Full Disk Access" >&2
    echo "first (Lesson 1)" >&2
    exit 1
fi

case "$existing" in
    0) ;;
    ''|*[!0-9]*)
        echo "unexpected answer from sqlite3: '$existing'; not planting" >&2
        exit 1 ;;
    *)
        echo "Terminal already has a Finder entry (allowed or switched off)." >&2
        echo "Turn it on or off in System Settings → Privacy & Security →" >&2
        echo "Automation → Terminal instead; there's no prompt to trigger." >&2
        exit 1 ;;
esac

mkdir "$LAB"
touch "$MARKER"

echo "Asking Finder for the startup disk's name. Answer the prompt."
if name=$(osascript -e 'tell application "Finder" to get name of startup disk' 2>&1); then
    echo "Finder answered: $name"
else
    echo "Finder refused: $name"
fi
echo "Undo with: lab/cleanup_automation.sh"

#!/bin/bash
# Lesson 2 lab: remove Terminal's Screen Recording grant made by
# plant_screen_recording.sh, and the lab folder. Refuses without the
# plant marker, so it can't remove a grant you had before the lab.
set -euo pipefail

LAB="$HOME/tccaudit-lab"
MARKER="$LAB/.screen-recording-planted"

if [ "$(id -u)" -eq 0 ]; then
    echo "refusing to run as root: run it as yourself, without sudo" >&2
    exit 1
fi

if [ ! -e "$MARKER" ]; then
    echo "nothing to clean up (no marker from plant_screen_recording.sh)"
    exit 0
fi

# Always with the bundle ID: without it, every app's grant is reset.
tccutil reset ScreenCapture com.apple.Terminal
echo "reset Screen Recording for com.apple.Terminal"

# Delete only the lab's own files, by name, then the folder if it's empty.
rm -f "$LAB/shot.png" "$LAB/shot2.png" "$MARKER"
if rmdir "$LAB" 2>/dev/null; then
    echo "removed $LAB"
else
    echo "left $LAB in place: it holds files this lab didn't make"
fi

#!/bin/bash
# Lesson 2 lab: remove Terminal's Screen Recording grant made by
# plant_screen_recording.sh, and the lab's files. Refuses without the plant
# marker, and asks first, showing when the lab was planted: if you switched
# Screen Recording on for Terminal yourself since then, answer no.
set -euo pipefail

LAB="$HOME/tccaudit-lab"
MARKER="$LAB/.screen-recording-planted"

if [ "$(id -u)" -eq 0 ]; then
    echo "refusing to run as root: run it as yourself, without sudo" >&2
    exit 1
fi

if [ -L "$LAB" ]; then
    echo "$LAB is a symlink, not the lab's folder; not touching it" >&2
    exit 1
fi

if [ ! -f "$MARKER" ]; then
    echo "nothing to clean up (no marker from plant_screen_recording.sh)"
    exit 0
fi

planted=$(stat -f '%Sm' "$MARKER")
echo "The lab was planted on $planted."
echo "This resets Screen Recording for Terminal (com.apple.Terminal)."
if [ ! -t 0 ]; then
    echo "not run from a terminal, so can't ask; not resetting" >&2
    exit 1
fi
read -r -p "Reset it now? [y/N] " answer
case "$answer" in
    y|Y|yes|YES) ;;
    *) echo "left as is"; exit 0 ;;
esac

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

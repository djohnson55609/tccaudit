#!/bin/bash
# Lesson 4 lab: undo plant_automation.sh.
#
# tccutil can only reset *all* of an app's Automation grants, not one
# controller → target pair. So while Terminal controls anything besides
# Finder, this only tells you how to switch Finder off in System Settings
# (the row stays, as a denial). --all-terminal-automation resets every
# Automation grant Terminal holds, after asking.
set -euo pipefail

USERDB="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
LAB="$HOME/tccaudit-lab"
MARKER="$LAB/.automation-planted"

all=no
case "${1:-}" in
    "") ;;
    --all-terminal-automation) all=yes ;;
    *) echo "usage: $0 [--all-terminal-automation]" >&2; exit 2 ;;
esac

if [ "$(id -u)" -eq 0 ]; then
    echo "refusing to run as root: run it as yourself, without sudo" >&2
    exit 1
fi

if [ -L "$LAB" ]; then
    echo "$LAB is a symlink, not the lab's folder; not touching it" >&2
    exit 1
fi

if [ ! -f "$MARKER" ]; then
    echo "nothing to clean up (no marker from plant_automation.sh)"
    exit 0
fi

if ! others=$(sqlite3 -batch -init /dev/null -readonly "$USERDB" \
    "select count(*) from access where service = 'kTCCServiceAppleEvents'
     and client = 'com.apple.Terminal'
     and indirect_object_identifier <> 'com.apple.finder';" 2>/dev/null); then
    echo "can't read your TCC database (does Terminal have Full Disk" >&2
    echo "Access? Lesson 1)" >&2
    exit 1
fi
case "$others" in
    ''|*[!0-9]*)
        echo "unexpected answer from sqlite3: '$others'; not resetting" >&2
        exit 1 ;;
esac

remove_lab_files() {
    rm -f "$MARKER"
    if rmdir "$LAB" 2>/dev/null; then
        echo "removed $LAB"
    else
        echo "left $LAB in place: it holds files this lab didn't make"
    fi
}

if [ "$others" -gt 0 ] && [ "$all" = no ]; then
    echo "Terminal has $others other Automation entr$([ "$others" -eq 1 ] && echo y || echo ies)"
    echo "(allowed or denied), and tccutil would reset those as well. Instead,"
    echo "switch Finder off in System Settings → Privacy & Security →"
    echo "Automation → Terminal. The row stays, as a denial, which tccaudit"
    echo "lists without flagging. Then run this again with"
    echo "--all-terminal-automation if you want a full reset, or delete the"
    echo "marker to finish: rm $MARKER && rmdir $LAB"
    # The marker stays, so --all-terminal-automation still works afterwards.
    exit 0
fi

planted=$(stat -f '%Sm' "$MARKER")
echo "The lab was planted on $planted."
if [ "$others" -gt 0 ]; then
    echo "This resets ALL of Terminal's Automation entries: Finder's and $others"
    echo "other(s). Each app will ask again the next time Terminal controls it."
else
    echo "This resets Terminal's Automation grants (only Finder's exists)."
fi
if [ ! -t 0 ]; then
    echo "not run from a terminal, so can't ask; not resetting" >&2
    exit 1
fi
read -r -p "Reset now? [y/N] " answer
case "$answer" in
    y|Y|yes|YES) ;;
    *) echo "left as is"; exit 0 ;;
esac

# Always with the bundle ID: without it, every app's Automation is reset.
tccutil reset AppleEvents com.apple.Terminal
echo "reset Automation for com.apple.Terminal"
remove_lab_files

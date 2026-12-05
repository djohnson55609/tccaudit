#!/bin/bash
# Lesson 5 lab: undo build_probe.sh and plant_launchagent.sh.
#
# Touches only the LaunchAgent labelled com.tccaudit.lab.probe, its plist,
# and named files in ~/tccaudit-lab. No tccutil: the probe never asked for a
# grant (Full Disk Access has no prompt). No rm -r: files are deleted by name
# and folders only if they're then empty.
set -euo pipefail

LABEL="com.tccaudit.lab.probe"
LAB="$HOME/tccaudit-lab"
APP="$LAB/Probe.app"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"

if [ "$(id -u)" -eq 0 ]; then
    echo "refusing to run as root: run it as yourself, without sudo" >&2
    exit 1
fi
for path in "$LAB" "$APP" "$PLIST"; do
    if [ -L "$path" ]; then
        echo "$path is a symlink, not the lab's; not touching it" >&2
        exit 1
    fi
done
if [ -d "$APP" ] && [ -n "$(find "$APP" -type l)" ]; then
    echo "$APP contains symlinks the lab didn't make; not touching it" >&2
    exit 1
fi

# The LaunchAgent: unload it (only this exact label), then its plist, and
# only if the plist is the one the lab wrote.
if launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1; then
    launchctl bootout "gui/$(id -u)/$LABEL"
    echo "unloaded $LABEL"
fi
if [ -f "$PLIST" ]; then
    found=$(plutil -extract Label raw "$PLIST" 2>/dev/null || true)
    if [ "$found" != "$LABEL" ]; then
        echo "$PLIST has label '$found', not the lab's; not touching it" >&2
        exit 1
    fi
    rm -f "$PLIST"
    echo "removed $PLIST"
fi

# The app bundle, by name.
if [ -d "$APP" ]; then
    found=$(plutil -extract CFBundleIdentifier raw "$APP/Contents/Info.plist" 2>/dev/null || true)
    if [ "$found" != "com.tccaudit.lab.probe" ]; then
        echo "$APP isn't the lab's Probe (bundle ID '$found'); not touching it" >&2
        exit 1
    fi
    rm -f "$APP/Contents/MacOS/probe" "$APP/Contents/Info.plist" \
          "$APP/Contents/_CodeSignature/CodeResources"
    for dir in "$APP/Contents/_CodeSignature" "$APP/Contents/MacOS" "$APP/Contents" "$APP"; do
        [ -d "$dir" ] && rmdir "$dir" 2>/dev/null || true
    done
    if [ -e "$APP" ]; then
        echo "left $APP in place: it holds files this lab didn't make"
    else
        echo "removed $APP"
    fi
fi

# The lab folder's files, by name; the folder only if it's then empty
# (Lesson 3's Peek files, if still there, keep it).
if [ -d "$LAB" ]; then
    rm -f "$LAB/probe" "$LAB/probe.swift" "$LAB/probe.log" \
          "$LAB/launchd.out" "$LAB/launchd.err" "$LAB/.probe-planted"
    if rmdir "$LAB" 2>/dev/null; then
        echo "removed $LAB"
    else
        echo "left $LAB in place: it holds files this lab didn't make"
    fi
fi

if launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1; then
    echo "warning: $LABEL still shows as loaded" >&2
else
    echo "$LABEL: not loaded (expected)"
fi

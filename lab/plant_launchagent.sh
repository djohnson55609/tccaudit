#!/bin/bash
# Lesson 5 lab: run the plain probe (~/tccaudit-lab/probe) once from launchd,
# as a LaunchAgent labelled com.tccaudit.lab.probe. Nothing from Terminal is
# in its family tree, so nothing of Terminal's should be inherited.
#
# It runs once at load (no KeepAlive, no schedule) and logs to
# ~/tccaudit-lab/probe.log. macOS may show a "Background Items Added"
# notification: that's Background Task Management (BTM, from pershunt) noticing it.
#
# Undo with lab/cleanup_probe.sh. Never writes to a TCC database.
set -euo pipefail

LABEL="com.tccaudit.lab.probe"
LAB="$HOME/tccaudit-lab"
CLI="$LAB/probe"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"

if [ "$(id -u)" -eq 0 ]; then
    echo "refusing to run as root: run it as yourself, without sudo" >&2
    exit 1
fi
if [ ! -f "$LAB/.probe-planted" ] || [ ! -x "$CLI" ] || [ -L "$CLI" ]; then
    echo "no probe from lab/build_probe.sh in $LAB; run that first" >&2
    exit 1
fi
if [ -e "$PLIST" ] || [ -L "$PLIST" ]; then
    echo "$PLIST already exists; run lab/cleanup_probe.sh first" >&2
    exit 1
fi
if launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1; then
    echo "$LABEL is already loaded; run lab/cleanup_probe.sh first" >&2
    exit 1
fi

# The plist below is written with the paths pasted in: refuse characters
# that would need escaping in XML.
case "$LAB" in
    *'&'*|*'<'*|*'>'*)
        echo "your home folder's path contains & < or >; this lab can't write a" >&2
        echo "valid plist for it" >&2
        exit 1 ;;
esac

[ -d "$HOME/Library/LaunchAgents" ] || mkdir "$HOME/Library/LaunchAgents"

cat > "$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$LABEL</string>
    <key>ProgramArguments</key>
    <array>
        <string>$CLI</string>
        <string>launchd</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>StandardOutPath</key>
    <string>$LAB/launchd.out</string>
    <key>StandardErrorPath</key>
    <string>$LAB/launchd.err</string>
</dict>
</plist>
PLIST
if ! plutil -lint "$PLIST"; then
    rm -f "$PLIST"
    echo "the plist didn't pass plutil -lint; removed it, nothing loaded" >&2
    exit 1
fi

launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo "Loaded $LABEL; it runs once now. Give it a second, then:"
echo "  tail -6 $LAB/probe.log"
echo "Undo with lab/cleanup_probe.sh."

#!/bin/bash
# Lesson 3 lab: build Peek, a harmless ad-hoc signed app
# (com.tccaudit.lab.peek) that counts the items in ~/Documents and logs
# whether macOS allowed it. Then launch it so macOS shows the real prompt.
#
#   lab/build_peek.sh          build, sign ad-hoc, launch
#   lab/build_peek.sh resign   change one word, rebuild, re-sign (not
#                              launched): the stored grant no longer matches
#
# Undo with lab/cleanup_peek.sh. Never writes to a TCC database.
set -euo pipefail

APP="$HOME/Applications/TCCAuditPeek.app"
LAB="$HOME/tccaudit-lab"
SRC="$LAB/peek.swift"
MARKER="$LAB/.peek-planted"
TCCDB="$HOME/Library/Application Support/com.apple.TCC/TCC.db"

if [ "$(id -u)" -eq 0 ]; then
    echo "refusing to run as root: run it as yourself, without sudo" >&2
    exit 1
fi

build_and_sign() {
    swiftc -O -o "$APP/Contents/MacOS/peek" "$SRC"
    codesign -f -s - "$APP"
    echo "signed ad-hoc; designated requirement:"
    codesign -d -r- "$APP" 2>&1 | sed -n 's/^# designated => /  /p'
}

if [ "${1:-}" = "resign" ]; then
    if [ ! -f "$MARKER" ] || [ ! -d "$APP" ]; then
        echo "no Peek from this script to re-sign; run lab/build_peek.sh first" >&2
        exit 1
    fi
    if [ -n "$(find "$APP" -type l)" ]; then
        echo "$APP contains symlinks the lab didn't make; not touching it" >&2
        exit 1
    fi
    old_req=$(codesign -d -r- "$APP" 2>&1 | sed -n 's/^# designated => //p')
    echo "old requirement:"
    echo "  $old_req"
    # A new word on every run, so the binary (and its cdhash) always changes.
    # The source line is: var line = "\(Date()) Documents: "
    sed -i '' "s/ Documents[^:\"]*: \"/ Documents (v$(date +%s)): \"/" "$SRC"
    build_and_sign
    new_req=$(codesign -d -r- "$APP" 2>&1 | sed -n 's/^# designated => //p')
    if [ -z "$new_req" ] || [ "$new_req" = "$old_req" ]; then
        echo "the requirement didn't change: Peek wasn't really replaced" >&2
        exit 1
    fi
    # Not launched: the grant still holds the old requirement, so
    # tccaudit can see the mismatch. Launching may make TCC update it.
    echo "Re-signed, not launched. Run python3 tccaudit.py --only user now;"
    echo "then, to see what TCC does, run: open \"$APP\""
    exit 0
fi

for path in "$APP" "$LAB"; do
    if [ -e "$path" ] || [ -L "$path" ]; then
        echo "$path already exists; run lab/cleanup_peek.sh first" >&2
        exit 1
    fi
done

if rows=$(sqlite3 -batch -init /dev/null -readonly "$TCCDB" \
        "select count(*) from access where client = 'com.tccaudit.lab.peek';" 2>/dev/null) &&
   [ "$rows" != "0" ]; then
    echo "a grant for com.tccaudit.lab.peek is still in your database (an" >&2
    echo "orphan from an earlier run); run lab/cleanup_peek.sh first" >&2
    exit 1
fi

created_apps=no
if [ ! -d "$HOME/Applications" ]; then
    mkdir "$HOME/Applications"
    created_apps=yes
fi
mkdir "$LAB"
touch "$MARKER"
# Remember whether ~/Applications is ours, so cleanup can remove it.
[ "$created_apps" = yes ] && touch "$LAB/.created-applications-folder"
mkdir -p "$APP/Contents/MacOS"

cat > "$SRC" <<'SWIFT'
import Foundation

// Peek: the tccaudit Lesson 3 lab app. It counts the items in ~/Documents
// (never reads or lists their names) and appends one line to
// ~/tccaudit-lab/peek.log saying whether macOS allowed it.
let fm = FileManager.default
let home = fm.homeDirectoryForCurrentUser
let docs = home.appendingPathComponent("Documents").path
let logURL = home.appendingPathComponent("tccaudit-lab/peek.log")

var line = "\(Date()) Documents: "
do {
    let count = try fm.contentsOfDirectory(atPath: docs).count
    line += "allowed (\(count) items)\n"
} catch {
    line += "denied\n"
}

if let handle = try? FileHandle(forWritingTo: logURL) {
    handle.seekToEndOfFile()
    handle.write(line.data(using: .utf8)!)
    handle.closeFile()
} else {
    try? line.write(to: logURL, atomically: true, encoding: .utf8)
}
SWIFT

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.tccaudit.lab.peek</string>
    <key>CFBundleName</key>
    <string>TCCAuditPeek</string>
    <key>CFBundleExecutable</key>
    <string>peek</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
</dict>
</plist>
PLIST

build_and_sign
open "$APP"
echo "Launched Peek. Allow the Documents prompt, then:"
echo "  tail -1 $LAB/peek.log"
echo "Re-sign it with: lab/build_peek.sh resign   Undo with: lab/cleanup_peek.sh"

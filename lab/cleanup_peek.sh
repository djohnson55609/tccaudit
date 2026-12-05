#!/bin/bash
# Lesson 3 lab: remove Peek (com.tccaudit.lab.peek), its Documents grant and
# its lab files. Works even after the app was deleted: tccutil finds apps
# through Launch Services, so a deleted app's grant can only be reset once
# an app with that bundle ID exists again. In that case this builds a
# do-nothing stub, registers it, resets, and removes the stub.
#
# Touches only com.tccaudit.lab.peek, ~/Applications/TCCAuditPeek.app and
# named files in ~/tccaudit-lab. No rm -r: files are deleted by name and
# folders only if they're then empty.
set -euo pipefail

BUNDLE_ID="com.tccaudit.lab.peek"
APP="$HOME/Applications/TCCAuditPeek.app"
LAB="$HOME/tccaudit-lab"
TCCDB="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
LSREGISTER=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister

if [ "$(id -u)" -eq 0 ]; then
    echo "refusing to run as root: run it as yourself, without sudo" >&2
    exit 1
fi

for path in "$APP" "$LAB"; do
    if [ -L "$path" ]; then
        echo "$path is a symlink, not the lab's; not touching it" >&2
        exit 1
    fi
done

# Never follow a symlink inside the bundle to somewhere else.
if [ -d "$APP" ] && [ -n "$(find "$APP" -type l)" ]; then
    echo "$APP contains symlinks the lab didn't make; not touching it" >&2
    exit 1
fi

# Only ever act on an app that is ours.
if [ -d "$APP" ]; then
    found=$(plutil -extract CFBundleIdentifier raw "$APP/Contents/Info.plist" 2>/dev/null || true)
    if [ "$found" != "$BUNDLE_ID" ]; then
        echo "$APP isn't the lab's Peek (bundle ID '$found'); not touching it" >&2
        exit 1
    fi
fi

made_stub=no
if [ ! -d "$APP" ]; then
    echo "Peek is gone; building a stub with its bundle ID so tccutil can find it"
    mkdir -p "$APP/Contents/MacOS"
    cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>$BUNDLE_ID</string>
    <key>CFBundleExecutable</key>
    <string>peek</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
</dict>
</plist>
PLIST
    printf 'int main(void){return 0;}\n' | clang -x c -o "$APP/Contents/MacOS/peek" -
    codesign -s - "$APP"
    made_stub=yes
fi

"$LSREGISTER" -f "$APP" || echo "warning: lsregister -f failed; trying the reset anyway" >&2
# Always with the bundle ID: without it, every app's Documents grant is reset.
if ! tccutil reset SystemPolicyDocumentsFolder "$BUNDLE_ID"; then
    echo "tccutil couldn't reset $BUNDLE_ID; leaving the app in place so you" >&2
    echo "can retry this script" >&2
    [ "$made_stub" = yes ] && echo "(the app there now is a do-nothing stub)" >&2
    exit 1
fi
echo "reset the Documents folder grant for $BUNDLE_ID"
[ "$made_stub" = yes ] && echo "(using a stub app)"
"$LSREGISTER" -u "$APP" || echo "warning: lsregister -u failed (harmless)" >&2

# Remove the app bundle's files by name, then its folders if empty.
rm -f "$APP/Contents/MacOS/peek" "$APP/Contents/Info.plist" \
      "$APP/Contents/_CodeSignature/CodeResources"
for dir in "$APP/Contents/_CodeSignature" "$APP/Contents/MacOS" "$APP/Contents" "$APP"; do
    [ -d "$dir" ] && rmdir "$dir" 2>/dev/null || true
done
if [ -e "$APP" ]; then
    echo "left $APP in place: it holds files this lab didn't make"
else
    echo "removed $APP"
fi

created_apps=no
[ -f "$LAB/.created-applications-folder" ] && created_apps=yes
if [ -d "$LAB" ]; then
    rm -f "$LAB/peek.swift" "$LAB/peek.log" "$LAB/.peek-planted" \
          "$LAB/.created-applications-folder"
    if rmdir "$LAB" 2>/dev/null; then
        echo "removed $LAB"
    else
        echo "left $LAB in place: it holds files this lab didn't make"
    fi
fi

# ~/Applications only if the lab created it and it's now empty.
if [ "$created_apps" = yes ] && rmdir "$HOME/Applications" 2>/dev/null; then
    echo "removed ~/Applications (the lab created it)"
fi

if rows=$(sqlite3 -batch -init /dev/null -readonly "$TCCDB" \
        "select count(*) from access where client = '$BUNDLE_ID';" 2>/dev/null); then
    echo "grants left for $BUNDLE_ID: $rows (expected 0)"
else
    echo "couldn't read your TCC database to confirm (Full Disk Access?)"
fi

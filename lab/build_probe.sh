#!/bin/bash
# Lesson 5 lab: build Probe, a harmless program that answers one question:
# "could this process read a file protected by Full Disk Access?" It reads
# the first 16 bytes of your user TCC.db (the file header, "SQLite format 3",
# never a grant) and prints who started it and who TCC holds responsible.
#
# Builds the same source twice:
#   ~/tccaudit-lab/probe                  a plain command-line program
#   ~/tccaudit-lab/Probe.app              an app bundle (com.tccaudit.lab.probe)
# Both are signed ad-hoc. Nothing is launched: the guide has you run each.
#
# Undo with lab/cleanup_probe.sh. Never writes to a TCC database.
set -euo pipefail

LAB="$HOME/tccaudit-lab"
SRC="$LAB/probe.swift"
CLI="$LAB/probe"
APP="$LAB/Probe.app"

if [ "$(id -u)" -eq 0 ]; then
    echo "refusing to run as root: run it as yourself, without sudo" >&2
    exit 1
fi

if [ -L "$LAB" ]; then
    echo "$LAB is a symlink, not the lab's; not touching it" >&2
    exit 1
fi
for path in "$SRC" "$CLI" "$APP" "$LAB/.probe-planted"; do
    if [ -e "$path" ] || [ -L "$path" ]; then
        echo "$path already exists; run lab/cleanup_probe.sh first" >&2
        exit 1
    fi
done

[ -d "$LAB" ] || mkdir "$LAB"
touch "$LAB/.probe-planted"

cat > "$SRC" <<'SWIFT'
import Foundation

// Probe: the tccaudit Lesson 5 lab program. It never opens the database as
// SQLite and never reads past the 16-byte file header.
//
// Argument 1 is a label saying how it was started (shell, bundle, open,
// launchd); it's only echoed into the log.

typealias RespFn = @convention(c) (pid_t) -> pid_t

func name(of pid: pid_t) -> String {
    var buf = [CChar](repeating: 0, count: 4096)
    return proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : "?"
}

// Undocumented, but exported by libSystem: the pid whose TCC grants apply
// to us. If it's ever missing, say so rather than guess.
func responsible(_ pid: pid_t) -> String {
    guard let sym = dlsym(dlopen(nil, RTLD_NOW),
                          "responsibility_get_pid_responsible_for_pid") else {
        return "unknown (function not found)"
    }
    let rpid = unsafeBitCast(sym, to: RespFn.self)(pid)
    return "\(rpid) \(name(of: rpid))"
}

let label = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "unlabelled"
let home = FileManager.default.homeDirectoryForCurrentUser.path
let tccdb = home + "/Library/Application Support/com.apple.TCC/TCC.db"
let me = getpid()

var result: String
let fd = open(tccdb, O_RDONLY)
if fd < 0 {
    result = "DENIED (\(String(cString: strerror(errno))))"
} else {
    var header = [UInt8](repeating: 0, count: 16)
    let n = read(fd, &header, 16)
    close(fd)
    if n == 16 && Array(header[0..<15]) == Array("SQLite format 3".utf8) {
        result = "ALLOWED (read the header: SQLite format 3)"
    } else {
        result = "opened, but the header wasn't what was expected"
    }
}

let report = """
\(Date()) [\(label)]
  program:     \(name(of: me))
  pid:         \(me)
  parent:      \(getppid()) \(name(of: getppid()))
  responsible: \(responsible(me))
  TCC.db:      \(result)

"""
print(report, terminator: "")

let logURL = URL(fileURLWithPath: home + "/tccaudit-lab/probe.log")
if let handle = try? FileHandle(forWritingTo: logURL) {
    handle.seekToEndOfFile()
    handle.write(report.data(using: .utf8)!)
    handle.closeFile()
} else {
    try? report.write(to: logURL, atomically: true, encoding: .utf8)
}
SWIFT

echo "building the plain program: $CLI"
swiftc -O -o "$CLI" "$SRC"
codesign -f -s - -i com.tccaudit.lab.probe-cli "$CLI"

echo "building the app: $APP"
mkdir -p "$APP/Contents/MacOS"
cp "$CLI" "$APP/Contents/MacOS/probe"
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.tccaudit.lab.probe</string>
    <key>CFBundleName</key>
    <string>TCCAuditProbe</string>
    <key>CFBundleExecutable</key>
    <string>probe</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>LSUIElement</key>
    <true/>
</dict>
</plist>
PLIST
codesign -f -s - "$APP"

echo
echo "Built. Signatures:"
codesign -dv "$CLI" 2>&1 | grep -E '^(Identifier|Signature)' | sed 's/^/  probe:     /'
codesign -dv "$APP" 2>&1 | grep -E '^(Identifier|Signature)' | sed 's/^/  Probe.app: /'
echo "Now follow lessons/05-inheritance.md, section 3.2. Undo with lab/cleanup_probe.sh."

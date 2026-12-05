# Lesson 3: Code requirements, or how a grant knows it's the same app

## 1. What it is

A TCC row names its client by bundle ID (`com.example.app`) or path. But
anyone can build an app and give it any bundle ID they like. If TCC trusted
the name alone, an attacker could make a fake app called
`com.microsoft.VSCode` and inherit every grant you gave VS Code.

So each grant also stores a **code requirement**: the `csreq` column you saw
in Lesson 1. It's a small compiled rule about the app's **code signature**,
such as "signed by Apple, with identifier com.apple.calculator". Each time the
app uses the permission, `tccd` checks the running app's signature against
that rule. If it doesn't satisfy the rule, the grant doesn't apply.

Every signed app also carries its own suggested rule, its **designated
requirement**. When you allow a prompt, that's normally what TCC stores.

There are three kinds you'll meet:

| Signed by | Designated requirement says | Survives an app update? |
|---|---|---|
| Apple | `identifier "com.apple.calculator" and anchor apple` | Yes: any Apple-signed build with that identifier |
| A developer (Developer ID) | `identifier "…" and anchor apple generic and certificate …` and the developer's Team ID | Yes, as long as the same developer signs it |
| Ad-hoc (no identity) | `cdhash H"…"`: the hash of this exact binary | **No.** Any change, even a rebuild of the same source, breaks it |

## 2. What you already know

| macOS | Windows | Linux |
|-------|---------|-------|
| Developer ID requirement (team + identifier) | AppLocker / WDAC **publisher** rule (signer + product name) | IMA appraisal with signatures |
| Ad-hoc `cdhash` requirement | AppLocker **hash** rule | IMA hash appraisal |
| `codesign -d -r-` | `Get-AuthenticodeSignature` | `evmctl` |

The difference: on Windows these rules decide whether a program may *run*.
On macOS, TCC uses them to decide whether a permission still belongs to the
program that's running.

## 3. Lab

### 3.1 Read some designated requirements

```bash
codesign -d -r- /System/Applications/Calculator.app
codesign -d -r- "/Applications/Visual Studio Code.app"
codesign -d -r- /System/Applications/Utilities/Terminal.app
```

- `-d` display, `-r-` print the requirement to stdout. The line you want is
  the one starting `designated =>`.
- Calculator and Terminal say `anchor apple`: Apple's own signature.
- VS Code says `anchor apple generic` (any certificate issued by Apple to a
  developer) plus `certificate leaf[subject.OU] = …`: Microsoft's Team ID.
  Only code signed by Microsoft's developer account can satisfy it.

### 3.2 Decode the requirement stored with a real grant

In Lesson 1 you toggled Example Editor's Desktop folder grant. Pull out its
stored requirement:

```bash
TCCDB="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
sqlite3 -readonly "$TCCDB" \
  "select hex(csreq) from access where client = 'com.example.editor' limit 1;" \
  | xxd -r -p | csreq -r - -t
```

What each part of the pipeline does:
- `hex(csreq)` prints the blob as hex text, since raw bytes don't survive a
  terminal.
- `xxd -r -p` turns the hex back into bytes.
- `csreq -r - -t` reads a compiled requirement from stdin (`-`) and prints it
  as text (`-t`).

Now compare it with the app's own:

```bash
codesign -d -r- "/Applications/Example Editor.app"
```

They should be the same rule. Then see how many grants have no requirement
at all:

```bash
sqlite3 -readonly "$TCCDB" "select count(*), sum(csreq is null) from access;"
```

Most of the rows without a requirement are Apple's internal services from
Lesson 1. How `tccd` treats a row with no requirement isn't documented, so
`tccaudit` won't guess about those rows.

### 3.3 Build Peek, a harmless app of your own

Peek counts the items in your Documents folder (it never reads their names)
and writes one line to a log. It gives us an ad-hoc signed app to experiment
with. Everything about it is marked `tccaudit` so it's easy to find and
remove.

```bash
mkdir -p ~/tccaudit-lab ~/Applications/TCCAuditPeek.app/Contents/MacOS
nano ~/tccaudit-lab/peek.swift
```

Paste:

```swift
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
```

Then its Info.plist, the file that gives an app its bundle ID:

```bash
nano ~/Applications/TCCAuditPeek.app/Contents/Info.plist
```

```xml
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
```

Compile it and sign it ad-hoc:

```bash
swiftc -O -o ~/Applications/TCCAuditPeek.app/Contents/MacOS/peek ~/tccaudit-lab/peek.swift
codesign -s - ~/Applications/TCCAuditPeek.app
codesign -dv ~/Applications/TCCAuditPeek.app
codesign -d -r- ~/Applications/TCCAuditPeek.app
```

- `swiftc -O -o …` compiles the source into the bundle's executable
  (`CFBundleExecutable` named it `peek`).
- `codesign -s -` signs with the identity `-`, which means ad-hoc (Lesson 1 of
  pershunt).
- `codesign -dv` should show `Identifier=com.tccaudit.lab.peek` and
  `Signature=adhoc`.
- The designated requirement is `cdhash H"…"`. **Copy that whole line**
  (from `cdhash` to the closing quote); you'll need it in 3.5.

### 3.4 Grant it, and find the grant

Launch it the way the Finder would:

```bash
open ~/Applications/TCCAuditPeek.app
```

`open` asks macOS to launch the app as itself, so **Peek** is the
responsible app, not Terminal. You should get a prompt: *"TCCAuditPeek"
would like to access files in your Documents folder*. Click **Allow**. (If
the app had already finished and the log says `denied`, click Allow anyway
and run `open` again.)

```bash
cat ~/tccaudit-lab/peek.log
```

Now find the row:

```bash
sqlite3 -readonly "$TCCDB" \
  "select service, auth_value, auth_reason from access where client = 'com.tccaudit.lab.peek';"
sqlite3 -readonly "$TCCDB" \
  "select hex(csreq) from access where client = 'com.tccaudit.lab.peek';" \
  | xxd -r -p | csreq -r - -t
```

The stored requirement should be the same `cdhash H"…"` you copied: the grant
belongs to *this exact binary*.

**A preview of Lesson 5.** Run the program directly, not through `open`:

```bash
~/Applications/TCCAuditPeek.app/Contents/MacOS/peek
tail -1 ~/tccaudit-lab/peek.log
```

Started this way, Terminal is the responsible app, and Terminal has Full
Disk Access. Predict: allowed or denied, and was there a prompt?

### 3.5 Re-sign it and watch the grant stop matching

Change one word of the source (any change makes a different binary). In
`peek.swift` change `Documents: ` to `Documents (v2): `, then rebuild and
re-sign:

```bash
nano ~/tccaudit-lab/peek.swift
swiftc -O -o ~/Applications/TCCAuditPeek.app/Contents/MacOS/peek ~/tccaudit-lab/peek.swift
codesign -f -s - ~/Applications/TCCAuditPeek.app
codesign -d -r- ~/Applications/TCCAuditPeek.app
```

`-f` forces replacing the old signature. The cdhash is different now. Test
the app against the *old* requirement you copied:

```bash
codesign --verify -R='cdhash H"PASTE-THE-OLD-HASH-HERE"' ~/Applications/TCCAuditPeek.app
echo "exit code: $?"
```

`--verify -R=<rule>` checks the app against a rule you give it: exit code 0
means it satisfies the rule, 3 means it doesn't. You should get 3: as far as
the stored grant is concerned, this is a different app. (Exit code 1 means
something else: the app's own signature is broken, because a file changed
*after* signing. `tccaudit` flags that too.)

Predict, then run:

```bash
open ~/Applications/TCCAuditPeek.app
tail -1 ~/tccaudit-lab/peek.log
```

Did it prompt again? Was it allowed? Check the row again (numbers and
decoded requirement). Did TCC update the stored requirement, keep the old
one, or replace the row?

### 3.6 Delete the app and see what's left behind

```bash
rm -r ~/Applications/TCCAuditPeek.app
sqlite3 -readonly "$TCCDB" \
  "select service, auth_value from access where client = 'com.tccaudit.lab.peek';"
```

`rm -r` here removes only the app bundle you built (an app is a folder).
The row is probably still there: deleting an app doesn't remove its grants.
That's an **orphaned grant**. It's harmless while nothing has that bundle ID
*and* satisfies the requirement. With a Developer ID requirement, a
reinstall of the same app (same bundle ID, same developer team) picks it up
again.

### 3.7 Clean up, and why the order matters

Try the obvious reset first:

```bash
tccutil reset SystemPolicyDocumentsFolder com.tccaudit.lab.peek
```

It fails with `No such bundle identifier "com.tccaudit.lab.peek" … (OSStatus
error -10814)`. `tccutil` doesn't look the bundle ID up in the TCC database.
It asks **Launch Services**, macOS's registry of installed apps, to find an
app with that ID, and you just deleted it. (-10814 is Launch Services'
"application not found".) So **once an app is gone, `tccutil` can't remove
its grants by bundle ID.** Never fall back to `tccutil reset
SystemPolicyDocumentsFolder` without the ID: that wipes the Documents grant of
every app.

The fix is to give Launch Services something to find again: a stub app with
the same bundle ID. It doesn't need to do anything.

```bash
mkdir -p ~/Applications/TCCAuditPeek.app/Contents/MacOS
nano ~/Applications/TCCAuditPeek.app/Contents/Info.plist   # paste the same Info.plist as in 3.3
printf 'int main(void){return 0;}\n' | clang -x c -o ~/Applications/TCCAuditPeek.app/Contents/MacOS/peek -
codesign -s - ~/Applications/TCCAuditPeek.app
LSREGISTER=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
"$LSREGISTER" -f ~/Applications/TCCAuditPeek.app
```

- `clang -x c … -` compiles a C program that just returns, read from stdin
  (`-`). Its only job is to make the bundle a real app.
- `lsregister -f` tells Launch Services about the app now, instead of
  waiting for it to notice.

Now the reset works. Then remove the stub (unregistering it first) and the
lab files:

```bash
tccutil reset SystemPolicyDocumentsFolder com.tccaudit.lab.peek
"$LSREGISTER" -u ~/Applications/TCCAuditPeek.app
rm -r ~/Applications/TCCAuditPeek.app
rm -f ~/tccaudit-lab/peek.swift ~/tccaudit-lab/peek.log
rmdir ~/tccaudit-lab
sqlite3 -readonly "$TCCDB" "select count(*) from access where client = 'com.tccaudit.lab.peek';"
```

The last command should print `0`. The lesson for real life: **reset an
app's grants before you delete it.** A grant left behind can only be removed
by reinstalling (or faking) the app, or by resetting that service for every
app.

### 3.8 Bring back

1. Example Editor's stored requirement vs `codesign -d -r-`: same?
2. The `count(*)` / `sum(csreq is null)` numbers.
3. After the first `open`: did it prompt, and the row's `auth_value`,
   `auth_reason` and decoded requirement.
4. Running `peek` directly from Terminal: prompt? allowed or denied?
5. After re-signing: did it prompt again, what did the log say, and what
   happened to the row and its requirement?
6. After deleting the app: was the row still there?
7. Did the stub app make `tccutil reset` work?
8. Anything that differed from this guide.

## 4. The attacker's view

- **Bundle-ID squatting fails.** A fake app named `com.microsoft.VSCode`
  can't satisfy Microsoft's Team ID requirement, so it gets none of VS Code's
  grants. That's exactly what `csreq` is for.
- **So attackers go *inside* the trusted app.** If malicious code runs inside
  a properly signed app (by injecting a library, abusing a plugin folder, or
  through an Electron app's scripting), the signature on disk still checks out
  and the grant applies. Apple's defenses are the hardened runtime and library
  validation, which stop an app from loading code not signed by its own
  developer or Apple. Lesson 5 comes back to this.
- **Ad-hoc grants are fragile but specific.** An ad-hoc grant only ever
  matches one exact binary, so a swapped binary loses the grant. But an
  ad-hoc app holding a high-risk grant still means someone granted power to
  unverifiable code. `tccaudit` has flagged that since Lesson 1.
- **Orphaned grants are leftovers.** They're harmless on their own, but they
  show what used to have access, and a Developer ID grant comes back to life
  when an app with the same bundle ID from the same developer is installed.

Defender's view: `tccaudit` now checks every grant's stored requirement
against the app on disk. It flags grants whose app no longer matches
(replaced, re-signed, or a different app reusing the bundle ID) and grants
whose app is gone.

## 5. Check yourself

1. Why isn't a bundle ID enough for TCC to trust an app?
2. What's the difference between `anchor apple` and `anchor apple generic`?
3. Why did rebuilding Peek from almost the same source break its grant, when
   VS Code's grants survive every update?
4. Run from Terminal directly, Peek behaved differently from when it was
   launched with `open`. Why?
5. You find an allowed Accessibility grant whose app no longer satisfies its
   requirement. Name two possible explanations.

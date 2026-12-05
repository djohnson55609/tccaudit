# Lesson 4: Automation, or one app controlling another

## 1. What it is

Mac apps can send each other **Apple Events**: messages like "Finder, tell
me the name of the startup disk" or "Terminal, run this command". AppleScript
(`osascript`, Script Editor) and Shortcuts are built on them, and so is a lot
of ordinary app-to-app glue.

Controlling another app reaches whatever that app can reach. If a script can
tell Mail to forward a message or tell Terminal to run a command, the script
effectively has Mail's or Terminal's access. So since macOS 10.14 TCC asks
first: *"Terminal" wants access to control "Finder"*.

Automation is different from every service you've met so far: a grant names
**two apps**.

| Column | For Automation |
|---|---|
| `service` | `kTCCServiceAppleEvents` |
| `client` | the app sending the events (the controller) |
| `indirect_object_identifier` | the app receiving them (the **target**), as a bundle ID |
| `indirect_object_identifier_type` | 0 = the target is a bundle ID |
| `indirect_object_code_identity` | the target's code requirement, the same kind of blob as `csreq` in Lesson 3 |

`csreq` pins down the controller and `indirect_object_code_identity` pins
down the target, so a fake "Finder" can't receive events meant for the real
one. The database's primary key includes the target, so Terminal → Finder and
Terminal → Mail are separate rows, each with its own answer.

(Other services sometimes use the `indirect_object_*` columns for something
that isn't an app. Your database has two File Provider rows that do.
`tccaudit` only treats the column as an app for Automation.)

## 2. What you already know

| macOS | Windows | Linux |
|-------|---------|-------|
| Apple Events / AppleScript | COM / DCOM automation (`New-Object -ComObject Outlook.Application`) | D-Bus method calls |
| Scripting another app's interface (System Events + Accessibility) | UI Automation, `SendInput` | `xdotool` on X11 |
| One TCC prompt per controller → target pair | No per-pair prompt. UIPI only stops a *lower*-integrity process from driving a higher one | X11: nothing stops it. Wayland: mostly blocked; portals are the sanctioned route (tools like `ydotool` go below the compositor via `uinput`) |

The macOS model is unusual: one consent per *pair* of apps, remembered in a
database you can read.

## 3. Lab

Everything here is harmless: the script only asks Finder for a name. You
need the `TCCDB` variable from Lesson 1:

```bash
TCCDB="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
```

### 3.1 What does Terminal already control?

```bash
sqlite3 -readonly "$TCCDB" \
  "select indirect_object_identifier, auth_value, auth_reason
   from access
   where service = 'kTCCServiceAppleEvents' and client = 'com.apple.Terminal';"
```

You should see one row, and it isn't Finder. **Write down its target.** It
matters for cleanup in 3.6.

Then look at all the Automation grants on the Mac:

```bash
sqlite3 -readonly "$TCCDB" \
  "select client, indirect_object_identifier, auth_value, auth_reason
   from access where service = 'kTCCServiceAppleEvents';"
```

Note the `auth_reason` (expected: 3). `tccaudit` doesn't know yet what 3
means. Your lab will tell us.

### 3.2 Ask Finder something, from Terminal

```bash
osascript -e 'tell application "Finder" to get name of startup disk'
```

- `osascript` runs AppleScript from the command line. `-e` gives it one line
  of script.
- `tell application "Finder" to …` sends Finder an Apple Event. `get name of
  startup disk` only reads a name; it changes nothing.

Before you answer the prompt, **predict**: which app will the prompt say
wants control: `osascript` or Terminal? (Hint: Lesson 2's responsible
process.)

Click **OK** (or **Allow**). It should print your disk's name, probably
`Macintosh HD`. **Write down the exact wording of the prompt.**

### 3.3 Find the row

```bash
sqlite3 -readonly "$TCCDB" \
  "select client, client_type, indirect_object_identifier,
          indirect_object_identifier_type, auth_value, auth_reason,
          datetime(last_modified, 'unixepoch', 'localtime')
   from access
   where service = 'kTCCServiceAppleEvents'
     and indirect_object_identifier = 'com.apple.finder';"
```

`datetime(…, 'unixepoch', 'localtime')` turns the stored seconds-since-1970
into a readable local time.

Decode both requirements: the controller's (`csreq`) and the target's
(`indirect_object_code_identity`):

```bash
sqlite3 -readonly "$TCCDB" \
  "select hex(csreq) from access
   where service = 'kTCCServiceAppleEvents' and client = 'com.apple.Terminal'
     and indirect_object_identifier = 'com.apple.finder';" \
  | xxd -r -p | csreq -r - -t

sqlite3 -readonly "$TCCDB" \
  "select hex(indirect_object_code_identity) from access
   where service = 'kTCCServiceAppleEvents' and client = 'com.apple.Terminal'
     and indirect_object_identifier = 'com.apple.finder';" \
  | xxd -r -p | csreq -r - -t

codesign -d -r- /System/Library/CoreServices/Finder.app
```

The second should match Finder's own designated requirement (the last
command): `identifier "com.apple.finder" and anchor apple`.

Now run the same script again:

```bash
osascript -e 'tell application "Finder" to get name of startup disk'
```

Predict first: will it prompt again?

### 3.4 Take it away in System Settings

Open **System Settings → Privacy & Security → Automation**. Find
**Terminal**, open it, and switch **Finder** off.

Predict, then check:

```bash
osascript -e 'tell application "Finder" to get name of startup disk'
echo "exit code: $?"
```

You should get an error ending in `(-1743)`. That's
`errAEEventNotPermitted`: the user said no. **Write down the full message.**

Then look at the row again (the first query in 3.3). Is it still there? What
are `auth_value` and `auth_reason` now?

Compare that with Lesson 1, where you toggled a folder grant in System
Settings: was the reason number the same?

### 3.5 A preview of Lesson 5

The grant belongs to **Terminal → Finder**, not to `osascript`. That means
anything started in Terminal can control Finder now: any script, any tool
you `curl` and run, and any AI agent running in your shell. Nobody gets asked
again. And while Terminal is the controller, Terminal's other grants (Full
Disk Access) come along too.

If you ran the same line from **Script Editor** instead, the prompt would
name Script Editor and the grant would be a separate row. You don't need to
try it.

### 3.6 Clean up, carefully

`tccutil reset` works per **controlling app**, not per pair:

```bash
tccutil reset AppleEvents com.apple.Terminal   # don't run this yet
```

would remove **every** Automation grant Terminal holds, including the one you
wrote down in 3.1. (Whether it also touches rows where Terminal is the
*target* isn't documented; we haven't tested it.) And never run `tccutil reset AppleEvents` without a bundle
ID: that wipes Automation for every app on the Mac.

Choose one:

- **A. Keep it switched off (recommended).** You already did this in 3.4. The
  row stays, but as a denial, and `tccaudit` lists denials without flagging
  them. Terminal's other grant is untouched. Nothing more to run.
- **B. Remove the row completely.** Run the reset above. Afterwards, the app
  from 3.1 will prompt again the next time Terminal tries to control it, and
  you answer that prompt again.

Check the result:

```bash
sqlite3 -readonly "$TCCDB" \
  "select indirect_object_identifier, auth_value from access
   where service = 'kTCCServiceAppleEvents' and client = 'com.apple.Terminal';"
```

This is a real limit of `tccutil`, and the reason `tccaudit` will never offer
to "fix" a grant for you: the only removal tool is coarser than the grants it
removes.

### 3.7 Bring back

1. Terminal's existing Automation target (3.1) and the `auth_reason` of
   the Automation rows.
2. The prompt: which app did it name, and its exact wording?
3. The new row: `client`, `client_type`, target, target type, `auth_value`,
   `auth_reason`.
4. Both decoded requirements. Did the target's match Finder's own?
5. Second run: prompt or no prompt?
6. After switching it off: the `-1743` message, and the row's numbers (or
   was it gone?).
7. Which cleanup you chose, and the final query's output.
8. Anything that differed from this guide.

## 4. The attacker's view

- **Some targets are worth more than others.** Controlling Notes reaches your
  notes. Controlling **Terminal** means typing commands into a window that
  holds Terminal's grants, which is Full Disk Access on this Mac.
  Controlling **Finder** reaches your files through Finder. Controlling
  **System Events** reaches login items and processes, and, if the
  controller also has Accessibility, keystrokes in any app. `tccaudit` will
  rate an Automation grant by its target.
- **Borrowing a controller.** An attacker doesn't need their own Automation
  grant if they can run code inside an app that already has one. A terminal
  with Terminal → Finder allowed is such an app. So is a script runner the
  user once allowed. That's why `tccaudit` already flags terminals and
  interpreters holding high-risk grants.
- **Consent fatigue.** The prompt names the controller, not the script. A
  user who clicked OK once for a legitimate tool has granted every future
  script started from the same app.
- **Not a bypass on its own.** You can't grant yourself Automation from a
  script: the prompt needs a person (or MDM). The risk is what was granted
  earlier and forgotten. That's what this lesson's checks are for.

## 5. Check yourself

1. Why does an Automation grant need two code requirements when every other
   grant has one?
2. You ran `osascript` but the prompt named Terminal. Why?
3. Why is Terminal → Finder riskier than Terminal → Notes? And why is
   *anything* → Terminal riskier still?
4. Why can't you remove just the Terminal → Finder grant with `tccutil`?
5. A colleague's Mac has `com.googlecode.iterm2 → com.apple.systemevents`
   allowed. What can a script run in iTerm do, and what other grant would
   make it worse?

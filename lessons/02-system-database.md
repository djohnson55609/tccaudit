# Lesson 2: The system TCC database

## 1. What it is

Lesson 1's database lives in your home folder and holds *your* answers:
your camera, your Documents folder, your contacts. A second database holds
the grants that reach beyond one user's data:

```
/Library/Application Support/com.apple.TCC/TCC.db
```

It's owned by `root`, has the same `access` table you mapped in Lesson 1,
and holds the most powerful permissions macOS has:

| Service (raw name) | System Settings → Privacy & Security → | What the app can do |
|---|---|---|
| `kTCCServiceSystemPolicyAllFiles` | Full Disk Access | Read (and write) every protected file of every user: Mail, Messages, Safari history, both TCC databases |
| `kTCCServiceAccessibility` | Accessibility | Control the computer: read what's on screen in other apps, click, type, move windows |
| `kTCCServiceScreenCapture` | Screen & System Audio Recording | See everything on the screen |
| `kTCCServiceListenEvent` | Input Monitoring | Read every key you type, in every app |
| `kTCCServicePostEvent` | Accessibility (event posting) | Inject keystrokes and clicks |
| `kTCCServiceDeveloperTool` | Developer Tools | Run software without Gatekeeper's checks |
| `kTCCServiceEndpointSecurityClient` | Full Disk Access (security tools) | Watch every process start, file open and more: how antivirus/EDR products see the system |
| `kTCCServiceSystemPolicyAppBundles` | App Management | Modify or delete other apps |

`tccd` is the process meant to change this file; macOS protects it from
other writers, even root. (Exactly how isn't visible on this Mac: there's no
SIP flag on the folder. We don't test it by trying to write.) You'll read it,
and change it only through System Settings and `tccutil`, the supported ways.

## 2. What you already know

| macOS | Windows | Linux |
|-------|---------|-------|
| Full Disk Access | `SeBackupPrivilege` (read any file regardless of ACLs) | `CAP_DAC_READ_SEARCH` |
| Accessibility | UI Automation; `UIAccess` apps that can drive other windows | X11: any client can drive any window; Wayland: blocked unless the compositor allows it |
| Input Monitoring | Nothing: any program can install a keyboard hook (`SetWindowsHookEx`), though it can't see input to elevated (admin) windows | X11: any client can read keys; the `input` group can read `/dev/input/*` |
| Screen Recording | Nothing: any program can capture the screen | X11: open to all clients; Wayland: the screencast portal asks |
| Endpoint Security | ETW and kernel callbacks used by EDR | eBPF, `fanotify`, auditd |

The interesting column is Windows: two permissions that macOS gates behind a
prompt, keylogging and screen capture, need no permission at all there. On
Linux the answer depends on X11 versus Wayland.

## 3. Lab: read the system database, then make and remove a grant

### 3.1 Open it read-only

```bash
SYSDB="/Library/Application Support/com.apple.TCC/TCC.db"
ls -l "/Library/Application Support/com.apple.TCC/"
sqlite3 -readonly "$SYSDB"
```

- Owned by `root:wheel`, `-rw-r--r--`. By Unix rules anyone can read it,
  but as in Lesson 1, TCC decides. You read it without `sudo` because
  Terminal has Full Disk Access.
- Note the other file there, `REG.db`. It isn't part of this course; peek at
  `.tables` in it if you're curious.

At the `sqlite>` prompt:

```sql
.schema access
.headers on
.mode column
select service, client, client_type, auth_value, auth_reason,
       datetime(last_modified, 'unixepoch', 'localtime') as changed
from access order by service;
```

Same columns as your own database. Fewer rows, but each one matters more.

### 3.2 Find Terminal's own grant

```sql
select service, auth_value, auth_reason from access where client = 'com.apple.Terminal';
```

You should see `kTCCServiceSystemPolicyAllFiles` with `auth_value` 2. What
`auth_reason` do you expect, from what you learned in Lesson 1? Check it.

**Before the Screen Recording lab**, confirm Terminal has no Screen Recording
row yet (the cleanup step at the end would remove it):

```sql
select count(*) from access
where service = 'kTCCServiceScreenCapture' and client = 'com.apple.Terminal';
```

It should print `0`. If it prints `1`, Terminal already had Screen Recording
before this lesson: skip 3.4 and don't run its cleanup.

### 3.3 The denied rows and reason 5

```sql
select service, client, client_type, auth_reason from access where auth_value = 0;
```

These are apps that are *listed* in System Settings but switched off. Open
**Privacy & Security → Full Disk Access** (and **Accessibility**, **Developer
Tools**) and find each one in the list.

Some of the denied Full Disk Access rows have `auth_reason` 5, a number you
haven't seen yet. Look at those apps' entries in System Settings. Do you
remember ever switching them off? Or did they appear in the list already
switched off, when the app asked for access? Write down what you find. If
they appeared without you touching them, reason 5 probably means "requested,
waiting for you to switch it on". That's a hypothesis to test, not a fact
yet.

Leave with `.quit`.

### 3.4 Make a Screen Recording grant, watch it, remove it

Make a folder for the lab:

```bash
mkdir -p ~/tccaudit-lab
```

Ask for a screenshot from Terminal:

```bash
screencapture -x ~/tccaudit-lab/shot.png
```

- `screencapture` is Apple's command-line screenshot tool; `-x` turns off the
  shutter sound.
- Terminal doesn't have Screen Recording, so macOS should show a prompt
  saying Terminal would like to record this computer's screen, with a button
  that opens System Settings. Note exactly what it says and offers.
- Open the screenshot: `open ~/tccaudit-lab/shot.png`. Without permission,
  macOS typically returns an image with only the desktop background and none
  of your windows, rather than an error. Write down what you see.

Now look for a row (in a second Terminal tab, or after `.quit`):

```bash
sqlite3 -readonly "$SYSDB" \
  "select service, client, auth_value, auth_reason, datetime(last_modified,'unixepoch','localtime') from access where service = 'kTCCServiceScreenCapture';"
```

Is there a Terminal row yet, and what are its numbers? (Prediction: the
prompt itself may write a denied or pending row.)

**Grant it.** In **Privacy & Security → Screen & System Audio Recording**,
switch Terminal on. macOS will probably ask to quit and reopen Terminal: a
running app doesn't pick up a new Screen Recording grant until it restarts.
Reopen Terminal, set `SYSDB` again, and re-run the query. Write down
`auth_value` and `auth_reason`.

Take another screenshot and open it:

```bash
screencapture -x ~/tccaudit-lab/shot2.png && open ~/tccaudit-lab/shot2.png
```

This time your windows are in it.

**Remove it:**

```bash
tccutil reset ScreenCapture com.apple.Terminal
rm ~/tccaudit-lab/shot.png ~/tccaudit-lab/shot2.png
rmdir ~/tccaudit-lab
```

- The lab's files are deleted by name, and `rmdir` removes the folder only
  if it's empty, so nothing else in it can be lost.
- `tccutil reset SERVICE BUNDLE_ID` removes that one app's grant for that one
  service. `ScreenCapture` is the service name without `kTCCService`.
- Without the bundle ID it would reset Screen Recording for **every** app.
  Always give it.

Re-run the query: Terminal's row is gone, and Terminal is no longer in the
Screen Recording list in System Settings.

### 3.5 Bring back

1. Terminal's FDA `auth_reason`.
2. What the denied FDA rows and System Settings showed you (3.3).
3. The Screen Recording row after the prompt (if any) and after switching it
   on: `auth_value`, `auth_reason`.
4. What the first screenshot contained.
5. Anything that didn't match this guide.

## 4. The attacker's view

- **Accessibility + Input Monitoring = keylogger and remote hands.** With
  Accessibility, malware can read other windows and drive other apps. (It
  can't click "Allow" on TCC prompts for itself: since macOS 10.14, consent
  prompts ignore synthetic clicks. Older malware did exactly that.) That's
  why it's the grant attackers most want users to approve.
- **Screen Recording = see everything**: passwords as you type them into
  fields that show them, messages, documents.
- **Full Disk Access = read everything, including the TCC databases** (so
  the attacker learns what else is worth stealing).
- **Borrow, don't ask.** Asking for these triggers a prompt that a careful
  user denies. It's quieter to run code *inside* something that already
  holds the grant. A terminal with Full Disk Access is the easiest target:
  any script started from it inherits the grant. From this lesson on,
  `tccaudit` flags terminals and script interpreters that hold high-risk
  grants, starting with your own Terminal. Lesson 5 goes deeper.
- **Remote login can inherit too.** System Settings → General → Sharing →
  Remote Login has an option "Allow full disk access for remote users". If
  switched on, it grants FDA to the helper that starts SSH sessions, so anyone
  who logs in over SSH gets Full Disk Access.

Defender's view: these grants are rare on a normal Mac (you have a handful).
Every one deserves a reason. An unfamiliar app, an unsigned one, or a terminal
or interpreter with Accessibility or Full Disk Access is the first thing to
look at.

## 5. Check yourself

1. Why does Full Disk Access live in the system database and not the user
   one?
2. Which two of these permissions need no permission at all on Windows?
3. Your screenshot without Screen Recording permission: what did macOS give
   you, and why might that be better (or worse) for a defender than an
   error?
4. Why is `tccutil reset ScreenCapture` without a bundle ID dangerous?
5. Terminal has Full Disk Access. Name two ways an attacker could benefit
   without ever triggering a new prompt.

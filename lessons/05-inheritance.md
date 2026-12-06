# Lesson 5: Inheritance, and the attacker's view

## 1. Whose grant is it?

So far every grant has named an app: Terminal, Finder, Peek. But programs
start other programs. When `osascript` asked to control Finder in Lesson 4,
the prompt named **Terminal**. When you ran `sqlite3` on the TCC database in
Lesson 1, it worked because **Terminal** had Full Disk Access, not
`sqlite3`.

TCC doesn't check the process that knocks on the door. It checks the
process **responsible** for it:

- A command-line program started from a terminal is the terminal's
  responsibility. It gets the terminal's grants, and its prompts name the
  terminal.
- An app started by Launch Services (double-click, `open`, the Dock) is
  responsible for itself.
- A program started by launchd (a LaunchAgent or LaunchDaemon, the things
  pershunt hunts) is normally responsible for itself.

macOS records this for every process. You can't see it in `ps`, but there's
an undocumented function, `responsibility_get_pid_responsible_for_pid`, that
returns it. This lesson's probe calls it so you can see the answer instead
of guessing.

**The skeleton key.** Put those together: Terminal has Full Disk Access on
this Mac, so *everything* you start in it can read your Mail, Messages,
Safari history, other apps' data, and the TCC databases themselves. That
includes every script, every `curl … | sh`, every npm or pip install hook,
and every AI agent running in your shell (this one included). Nobody is
asked. That's why `tccaudit` flags terminals and interpreters holding
high-risk grants, and why Lesson 6 ends with a decision about it.

### The open question from Lesson 2

During Lesson 2, the Claude Code session in your Terminal updated itself and
from then on ran from inside an app bundle
(`~/.local/share/claude/ClaudeCode.app/Contents/MacOS/claude`), **still
started from Terminal's shell**. Its reads of the system database then failed
with `authorization denied`. The guess was that TCC treated the bundle as
responsible for itself, even though Terminal started it. This lab tests that
guess with a program you build twice: once as a plain binary and once inside
an `.app`.

## 2. What you already know

| macOS | Windows | Linux |
|-------|---------|-------|
| A child of Terminal gets Terminal's TCC grants | A child process inherits its parent's access token (and an elevated parent gives an elevated child) | `fork`/`exec` keep the uid, groups and (with ambient caps) capabilities |
| The *responsible* process, not the parent, is what counts | — (no separate "responsible" idea) | — |
| An app launched by Launch Services or launchd starts with its own grants | A service started by the SCM gets the service account's token, not yours | A systemd unit gets its own `User=` and sandboxing, not your shell's |
| Borrowing a granted app (injection, plugins, interpreters) | Token theft, DLL injection into a privileged process | `ptrace` into a process with the access you want |

The big difference: on Linux and Windows, *you* (your uid or token) are the
thing that has access. On macOS, for TCC-protected data, the *app* has it,
and root without the app's grant gets nothing.

## 3. Lab

Everything here is harmless. The probe opens your user `TCC.db` and reads
**only the first 16 bytes**: the file header, which is `SQLite format 3` in
every SQLite database. It never reads a grant. If it can read the header, it
could read the whole file, and that's all we want to know.

Nothing in this lab creates a TCC grant. Full Disk Access never prompts; a
program either has it (through whoever is responsible for it) or gets
`Operation not permitted`.

### 3.1 Build the probe

```bash
cd ~/Projects/tccaudit
lab/build_probe.sh
```

It builds the same Swift source twice:

- `~/tccaudit-lab/probe`: a plain command-line program, ad-hoc signed;
- `~/tccaudit-lab/Probe.app`: an app bundle with bundle ID
  `com.tccaudit.lab.probe`, ad-hoc signed. `LSUIElement` means no Dock icon
  and no window.

Read `~/tccaudit-lab/probe.swift` before you run anything. Check that it only
reads 16 bytes, and find the `dlsym` call that looks up the responsibility
function.

Each run prints, and appends to `~/tccaudit-lab/probe.log`:

```
<date> [<how it was started>]
  program:     <its own path>
  pid:         ...
  parent:      <pid> <parent's path>
  responsible: <pid> <path of the process TCC holds responsible>
  TCC.db:      ALLOWED (...) or DENIED (Operation not permitted)
```

### 3.2 Run 1: the plain program, from Terminal

Predict first: who is responsible, and will it be allowed?

```bash
~/tccaudit-lab/probe shell
```

Compare its `parent` (your shell, `zsh`) with `responsible`. They aren't the
same process.

### 3.3 Run 2: the app's program, started from the shell

This is the ClaudeCode.app case: a program *inside an app bundle*, started
directly from your shell, not through `open`.

```bash
~/tccaudit-lab/Probe.app/Contents/MacOS/probe bundle
```

Predict before you run it. Nobody has checked this on this Mac yet; your
answer settles the Lesson 2 question.

### 3.4 Run 3: the app, launched with `open`

```bash
open ~/tccaudit-lab/Probe.app --args open
sleep 1; tail -6 ~/tccaudit-lab/probe.log
```

`open` asks Launch Services to start the app, the same as double-clicking
it. `--args open` passes the label. There's no window, so read the log.

Predict first. What's the parent this time?

### 3.5 Run 4: the plain program, from launchd

The same `probe` that was allowed in run 1, but started by launchd as a
LaunchAgent:

```bash
cat lab/plant_launchagent.sh     # read it first
lab/plant_launchagent.sh
sleep 1; tail -6 ~/tccaudit-lab/probe.log
```

It loads `~/Library/LaunchAgents/com.tccaudit.lab.probe.plist`, which runs
the probe once (`RunAtLoad`, no repeat). macOS may show a **Background Items
Added** notification: that's Background Task Management from pershunt's
lessons noticing a new LaunchAgent.

Predict first: run 1 was allowed. Same program, same user. Allowed?

### 3.6 The pershunt tie-in

While the agent is still installed, run pershunt:

```bash
cd ~/Projects/pershunt
python3 pershunt.py --only launchd
cd ~/Projects/tccaudit
```

Does it find `com.tccaudit.lab.probe`? What does it flag?

Put the two tools side by side. pershunt tells you **what starts on its
own**. tccaudit tells you **what each program may do**. The probe shows the
link between them: something launchd starts doesn't inherit your terminal's
grants. So an attacker who wants Full Disk Access in a persistent item has
to borrow an app that has it (section 4), or trick you into granting it.

### 3.7 Optional: Terminal without Full Disk Access

Only if you want to. **Do it last, after you've written down everything
else.** Switching Terminal's FDA off and restarting Terminal also ends this
Claude Code session, which runs inside Terminal.

1. System Settings → Privacy & Security → Full Disk Access → switch
   **Terminal** off. Quit Terminal (⌘Q) and open it again.
2. `~/tccaudit-lab/probe shell-no-fda`. Predict: allowed?
3. Switch Terminal back **on** and restart Terminal again. (Or leave it off.
   That's the Lesson 6 decision, and you can make it early.)

### 3.8 Clean up

```bash
cat lab/cleanup_probe.sh         # read it first
lab/cleanup_probe.sh
```

It unloads the LaunchAgent (only that exact label), deletes its plist, and
deletes the lab's files by name. `~/tccaudit-lab` goes too if nothing else
is in it. There's no `tccutil` step because the probe never got a grant to
remove.

Check:

```bash
ls ~/Library/LaunchAgents/ | grep tccaudit      # expect nothing
ls ~/tccaudit-lab 2>&1                          # expect "No such file" (or only Lesson 3 leftovers)
```

### 3.9 Spot the preconditions by hand

These commands are read-only and take a minute. Pick one app that holds a
high-risk grant (from `python3 tccaudit.py`, any app with Full Disk Access,
Accessibility, Screen Recording or Automation), plus Terminal for
comparison:

```bash
APP="/Applications/Visual Studio Code.app"     # or your pick

# Hardened runtime? Look for "flags=0x10000(runtime)".
codesign -dv --verbose=4 "$APP" 2>&1 | grep -E '^(CodeDirectory|Runtime)'

# Entitlements: look for the four in the table in section 4.
codesign -d --entitlements - --xml "$APP" 2>/dev/null | plutil -p -

# Electron?
ls "$APP/Contents/Frameworks" | grep -i electron

# Terminal, for comparison:
codesign -dv --verbose=4 /System/Applications/Utilities/Terminal.app 2>&1 | grep '^CodeDirectory'
```

Terminal shows `flags=0x0(none)`: no hardened runtime. That's *not* a hole:
Apple's own system programs are protected by the system itself. That's why
`tccaudit` will only flag a missing hardened runtime on code Apple didn't
sign.

### 3.10 Bring back

1. Each run's `parent`, `responsible` and `TCC.db` lines (runs 1–4, and 3.7
   if you did it).
2. Run 2's result in particular: was the bundle responsible for itself?
   Does that explain the Lesson 2 observation?
3. Did the Background Items Added notification appear?
4. What pershunt said about `com.tccaudit.lab.probe`.
5. From 3.9: which app you checked, its runtime flag, any of the four risky
   entitlements, Electron or not.
6. The cleanup output and the two checks.
7. Anything that differed from this guide.

## 4. The attacker's view: borrowing a grant

Getting a TCC grant means a person clicks Allow (or an MDM profile grants
it). Attackers would rather not ask. The known ways around that are all
forms of **borrowing**: getting code to run as, or on behalf of, a process
that already holds the grant. Each class below comes with the precondition a
defender can look for. This lesson stops there: no bypass is reproduced.

**Your lab sets a condition on all of them.** Run 1 vs run 4 showed that a
program started from Terminal runs under Terminal's responsibility. So
`DYLD_INSERT_LIBRARIES` or `ELECTRON_RUN_AS_NODE` typed into your shell only
gets *Terminal's* grants, which the shell already had. To get the *app's*
grant, the attacker has to have the app started on its own, like runs 3 and
4: by a LaunchAgent (launchd) or by `open`. That's another reason pershunt
and tccaudit belong together.

| Class | How it works | Precondition to look for | `tccaudit` |
|---|---|---|---|
| **Borrow a terminal or interpreter** | Run code in something that already has the grant | A terminal, `python3`, `osascript`, `node`, etc. holding FDA / Accessibility / Automation | flagged since Lesson 2 |
| **Borrow through Automation** | Tell a granted app to do it (Lesson 4) | Automation of Terminal, Finder, System Events, Shortcuts | flagged since Lesson 4 |
| **Code injection at launch** | `DYLD_INSERT_LIBRARIES` loads the attacker's library into the granted app when it starts | No hardened runtime (non-Apple code, and not marked "restrict" or "library-validation", which also make dyld refuse), or entitlement `com.apple.security.cs.allow-dyld-environment-variables` | Lesson 5 |
| **Plugin loading** | Drop a plugin or library where the granted app loads it from | Entitlement `com.apple.security.cs.disable-library-validation` (loads code signed by anyone) | Lesson 5 |
| **Debugger attach** | Attach to the running app and make it run code | Entitlement `com.apple.security.get-task-allow` (meant for development builds) | Lesson 5 |
| **Electron as an interpreter** | `ELECTRON_RUN_AS_NODE=1` turns an Electron app into a Node shell carrying the app's grants; `--inspect` lets a debugger run code in it | Electron app whose RunAsNode fuse (for the first) or NodeCliInspect fuse (for the second) is still on | Lesson 5 |
| **Redirected database** | Old, fixed bugs made `tccd` use a database the attacker controlled: CVE-2020-9934 changed `HOME` for `tccd`; others mounted over or redirected `~/Library` | The TCC folder or `~/Library` is a mount point or symlink | Lesson 5 |

Some notes:

- **Why SIP matters here.** The system TCC database, `tccd` and Apple's own
  apps are protected by System Integrity Protection. With SIP off, root can
  just edit the database. That's why this project never asks you to turn it
  off.
- **Each fix makes the next one look different.** Apple fixes individual
  bugs. The classes stay. Researchers such as Csaba Fitzl and Wojciech
  Reguła have published many examples of each (look up their talks if you
  want the details). The preconditions above are what those examples have in
  common.
- **Electron apps are worth a look.** Many desktop apps are
  Electron apps (VS Code is one). An Electron app that
  still has its RunAsNode fuse on is an interpreter carrying all of its
  grants. `tccaudit` reads the fuses from the app's files without running
  it, but only for apps holding a **high-risk** grant (Full Disk Access,
  Accessibility, Screen Recording, Automation of a terminal, Finder or
  System Events, …). An Electron app holding only Camera or Microphone isn't
  checked. Check it by hand the way you did in 3.9.
- **The hint, not the verdict.** A missing hardened runtime on an app with a
  Camera grant matters less than one with Full Disk Access, and an app with
  `disable-library-validation` may have good reasons (plugins). `tccaudit`
  only checks these on allowed, high-risk grants, and only says what the
  precondition makes possible.
- **Even reading `codesign` is attacker territory.** `codesign` prints the
  program's path first, and a folder name can contain a newline. The Lesson 5
  review showed that a folder named `X⏎Authority=Software Signing` made a
  Developer ID app read as Apple's, which skipped every check in this
  lesson. `tccaudit` now refuses to interpret paths with invisible
  characters and flags them instead. Any tool that parses another tool's
  text output has this problem.

## 5. Check yourself

1. You run `python3 script.py` in Terminal and it reads `~/Library/Mail`.
   Python never got Full Disk Access. Why did it work, and whose grant was
   used?
2. The same probe was allowed from Terminal and denied from launchd. Same
   user, same file. What changed?
3. What did run 2 show about the ClaudeCode.app observation from Lesson 2?
4. An attacker has a LaunchAgent on your Mac (pershunt found it) and wants
   your Messages. Name two ways they might borrow Full Disk Access, and the
   sign `tccaudit` would show for each.
5. Why is a missing hardened runtime a flag on a Developer ID app but not on
   Terminal?

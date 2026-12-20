# tccaudit — macOS Privacy Permission Auditor

`tccaudit` lists every privacy permission granted on a Mac (camera,
microphone, screen recording, Full Disk Access, Accessibility, Automation,
files and folders, and more), explains each one, checks who signed each app
that holds one, and flags risky grants. **It only reads; it never changes a
grant.**

macOS stores these grants in two TCC (Transparency, Consent and Control)
databases. It's built one lesson at a time alongside hands-on labs in
[`lessons/`](lessons/): each part of TCC is first explored by hand in
Terminal, then added to the tool. It's the companion to `pershunt`: pershunt
shows what starts automatically, tccaudit shows what those programs are
allowed to do.

**Status:** complete — all six lessons done.

| Lesson | Topic | Status |
|--------|-------|--------|
| 1 | The user TCC database; Full Disk Access | done |
| 2 | The system database; what each service protects | done |
| 3 | Code requirements: grants tied to signatures | done |
| 4 | Automation (Apple Events) | done |
| 5 | Inheritance and the attacker's view | done |
| 6 | Snapshots and diff; the Full Disk Access decision | done |

## Requirements

macOS and Python 3.9 or newer (Apple's system `python3` is enough). There is
nothing to install: it uses only the standard library.

```bash
git clone https://github.com/djohnson55609/tccaudit.git
cd tccaudit
python3 tccaudit.py
```

## Requirement: Full Disk Access

macOS protects the TCC databases with TCC itself: reading them needs **Full
Disk Access** for the app you run `tccaudit` from (Terminal), and `sudo`
doesn't help. Grant it in System Settings → Privacy & Security → Full Disk
Access. Be aware of the trade-off: every program started from that terminal
inherits Full Disk Access. The author's choice (Lesson 6): keep it off, and
switch it on only while auditing. That grant is stored in the system database, which
`tccaudit` reads from Lesson 2 on, and is flagged there like any other.

## Usage

```bash
python3 tccaudit.py                 # every grant, with explanations
python3 tccaudit.py --brief         # hide the explanations
python3 tccaudit.py --json          # machine-readable output
python3 tccaudit.py --allowed-only  # hide denied entries
python3 tccaudit.py --only user     # just the user database
python3 tccaudit.py --only system   # just the system database
python3 tccaudit.py --save-snapshot ~/tccaudit-snapshots/2026-12-05.json  # a baseline
python3 tccaudit.py --diff ~/tccaudit-snapshots/2026-12-05.json           # changes since
python3 tccaudit.py --diff FILE --json                                    # the same, as JSON
```

### Snapshots and diff (Lesson 6)

`--save-snapshot FILE` writes every grant, with everything tccaudit worked
out about it, to a new file. `--diff FILE` runs the checks again and prints
what was **added**, **removed** or **changed** since:

```
== Changes since base.json (taken 2026-12-05 16:40) ==

Changed:
  Documents folder: com.example.helper  [user database]
    requirement_check: matches -> does not match
    new flag: the app on disk doesn't satisfy this grant's code requirement: ...

0 added, 0 removed, 1 changed.
```

- **Identity** is the `access` table's primary key (service, client, client
  type, target), plus which database. Everything else is state: allowed,
  reason, when it changed, where the app is, its signature, requirement
  check, hardened runtime, entitlements, Electron fuses, flags.
- It catches what a raw database diff can't. Replacing or re-signing an app
  changes nothing in its row until TCC checks the app again (verified in the Lesson 6 lab), but tccaudit
  checks the app against the stored requirement on every run, so the diff
  shows it.
- A database that was skipped (no Full Disk Access) or not read (`--only`)
  in either run is **not compared**, and the diff says so. Otherwise a
  baseline taken without access would make every grant look added.
  `--save-snapshot` warns about a skipped database. If *no* database was
  compared, `--diff` says "Nothing compared" (never "No changes.") and exits
  with code 3, so a forgotten Terminal restart can't pass as a clean audit.
- Snapshots are written with mode `0600` and never over an existing file.
  They list which apps hold which grants, so keep them in a private folder
  (`mkdir -m 700 ~/tccaudit-snapshots`), not in `/tmp` or this repo.
- A snapshot can be edited by anything running as you. For a baseline you
  rely on, keep a copy off the Mac.
- `--allowed-only` can't be combined with either option (a filtered
  snapshot would make denied grants look removed). Exit code 2 means the
  snapshot couldn't be written or read; the reason goes to stderr.
- Reading a snapshot is defensive: regular files only (no FIFO hangs), at
  most 50 MiB, every field type-checked, and every value printed escaped.

Without Full Disk Access the section reads `skipped: … grant Full Disk Access
to your terminal …` instead of failing. A misspelled or absent database says
`not found` instead, so the two causes can't be confused. (Verified on the
real Mac: with Terminal's Full Disk Access switched off, the run prints the
skipped line and exits normally.)

Sample output (placeholder data):

```
== Your privacy grants (user database) ==
  Your answers to privacy prompts, stored in ~/Library/Application
  Support/com.apple.TCC/TCC.db: camera, microphone, ...

  Camera  (kTCCServiceCamera, medium risk)
    client:    /Users/alice/.cache/helper (path)
    status:    allowed, answered the prompt
    app:       /Users/alice/.cache/helper
    signature: adhoc
    ! ad-hoc signed client
    ! client in hidden folder

  Downloads folder  (kTCCServiceSystemPolicyDownloadsFolder, medium risk)
    client:    com.example.editor (bundle id)
    status:    allowed, answered the prompt
    changed:   2026-12-03 21:08
    app:       /Applications/Example Editor.app
    signature: developer (Developer ID Application: Example Corp (ABCDE12345))

2 grants (2 allowed), 1 flagged. Flags are hints, not verdicts.
```

### What it shows for each grant

- **The permission** in plain words, its raw TCC name, and a risk tier:
  `high` (control of the Mac: Full Disk Access, Accessibility, Screen
  Recording, Input Monitoring, …), `medium` (personal data and devices),
  `low`, or `internal` (Apple plumbing System Settings never shows). High
  risk first, internal last. Automation is rated by what it controls
  (Lesson 4): `high` for a terminal, System Events, Finder or Shortcuts,
  `medium` for any other app, and `high` when the target can't be told.
- **Client**: the bundle ID or program path the grant belongs to, and the app
  found on disk for it (searched in `/Applications`, `/System/Applications`,
  their `Utilities` folders, `/System/Library/CoreServices`, and
  `~/Applications`).
- **Target** (Automation, Lesson 4): the app being controlled, where it is
  on disk, its stored requirement (`indirect_object_code_identity`) and
  whether it matches, found and checked the same way as the client. Other
  services that use the same column for something that isn't an app (File
  Provider) show it as `object:` and it's never looked up.
- **Status**: `allowed`/`denied` and why (`answered the prompt`, `set in
  System Settings`). Only numbers confirmed by observation are translated;
  others print as `value N` / `reason N`.
- **Signature** of the client: `apple`, `developer` (with signer), `adhoc`,
  `unsigned`, `missing`, `unknown`, `name has control characters`, `apple (system component)` (no app on
  disk, but the grant's requirement says Apple: a built-in daemon or
  service), or `not found`.
- **Requirement and check** (Lesson 3): the grant's stored code requirement
  as text, and whether the app on disk satisfies it: `matches`, `does not
  match`, `signature broken`, `no requirement stored`, `app not found`, or
  `unknown`. Before calling an app missing it looks inside installed apps
  (helpers, login items, extensions), in `/Library/SystemExtensions`, and asks
  Spotlight (`mdfind`; the Trash is ignored). If the first app found doesn't
  match, other copies with the same bundle ID are tried.
- **Flags** (allowed grants only; a denial is good news): ad-hoc signed or
  unsigned client, client in a temporary/shared folder (including the
  per-user `$TMPDIR` under `/var/folders`; case-insensitive), client in a
  hidden folder. And (Lesson 2), for high-risk grants: **a terminal holds
  this** (Terminal, iTerm2, Warp, Ghostty, kitty, Alacritty, WezTerm, Hyper,
  Tabby, and VS Code for its built-in terminal; by bundle ID, or by the
  `.app` a path client is in), **a script interpreter holds this** (`bash`,
  `zsh`, `fish`, `python3`, `python3.11`, `osascript`, `node`, … as a path
  client, or a framework Python's `Python.app`: `com.apple.python3`,
  `org.python.python`), and **remote login (SSH) sessions inherit
  this grant** (`/usr/libexec/sshd-keygen-wrapper`, which macOS adds to Full
  Disk Access when Remote Login's "Allow full disk access for remote users"
  is on). Whatever these start inherits the grant. And (Lesson 3): **the app
  on disk doesn't satisfy this grant's code requirement** (replaced,
  re-signed, or a different app using the same bundle ID), **the app's
  signature is broken** (a file changed after signing), **no app with this
  bundle ID found** (an orphaned grant; only for a bundle ID with a non-Apple
  requirement), and **the program this grant names no longer exists** (a path
  client whose file is gone). And (Lesson 4), for allowed Automation: **can
  type commands into a terminal** (they run with its grants, e.g. Full Disk
  Access), **controls System Events** (login items, processes, and with
  Accessibility keystrokes and clicks in any app), **controls the Finder**
  (open, copy, move and delete your files), **controls Shortcuts** (run any
  of your shortcuts, including shell-script ones), and **the app being
  controlled doesn't satisfy the requirement stored for it** or **has a
  broken signature**. And (Lesson 5), for allowed high-risk grants of code
  Apple didn't sign: ways other code could get in and use the grant, read
  from the app's signature and files without running it. **No hardened
  runtime** (`DYLD_INSERT_LIBRARIES` injection; never flagged on Apple's own
  code, which the system protects anyway, nor on code marked `restrict` or
  `library-validation`, which dyld also protects), **allows DYLD_ environment
  variables**, **loads plugins signed by anyone**
  (`disable-library-validation`), **can be debugged** (`get-task-allow`),
  and for Electron apps **can run as a Node.js interpreter** (RunAsNode fuse
  on) and **accepts --inspect** (NodeCliInspect fuse on). An Electron app
  whose fuses can't be read gets a softer "check that RunAsNode and
  NodeCliInspect are off". The NodeOptions fuse is shown but not flagged:
  packaged Electron apps accept only two harmless `NODE_OPTIONS`.
  "Couldn't tell" never raises a flag. The launch-time ones (DYLD, RunAsNode,
  --inspect) say "when it's started by launchd or open": started from a
  terminal, the terminal is responsible and its grants apply instead (the
  Lesson 5 lab shows this). Limitation: `codesign` describes only this Mac's
  own architecture slice of a universal app; another slice run under
  Rosetta could differ.
- **A path with invisible characters** (Lesson 5 review): `codesign` starts
  its output with the program's path, so a newline in a folder or program
  name could forge lines such as `Authority=Software Signing`. Such a client
  gets the signature `name has control characters`, isn't interpreted
  further, and is flagged on any allowed grant.
- **Runtime, entitlements, Electron** (Lesson 5, same grants): `runtime:
  hardened` / `not hardened`, the entitlements that matter (`allow-jit`
  shown for context), and the three fuses as `on` / `off` / `unknown`.
- **Database warnings** (Lesson 5): if `TCC.db` or a folder above it up to
  `Library` is a symlink or a mount point, the section says so: the
  database read may not be the one macOS uses (old TCC bypasses redirected
  it this way).
- **What runs with borrowed grants** (Lesson 5, text output without
  `--brief`): one line per terminal or interpreter that holds allowed
  grants, e.g. "Anything you run in Terminal inherits: Automation of Finder,
  System Events; Full Disk Access". TCC checks the *responsible* app, and a
  terminal is responsible for everything started in it.

"Read-only" means the database contents: it is opened with SQLite's
`mode=ro` and never copied. If macOS keeps the live database in WAL mode,
SQLite still records its read position in the shared-memory `TCC.db-shm`
file, as any reader does.

## What I learned

- **Permissions follow the responsible app.** Anything started from a terminal
  uses the terminal's grants, so Full Disk Access on a terminal is wide open.
- **A grant is tied to a code signature.** Re-signing an ad-hoc app leaves the
  grant in place but no longer matching, which only a re-check shows.
- **Deleting an app does not delete its grants.** Reset them first: `tccutil`
  cannot find an app that is gone.

## Sections

| Section | Database | Holds |
|---------|----------|-------|
| Your privacy grants | `~/Library/Application Support/com.apple.TCC/TCC.db` | camera, microphone, folders, Photos, Contacts, Automation, … |
| Machine-wide grants | `/Library/Application Support/com.apple.TCC/TCC.db` | Full Disk Access, Accessibility, Screen Recording, Input Monitoring, Developer Tools, Endpoint Security |

Each section is read independently: if one can't be read, it says why and the
other still prints. Neither needs `sudo`.

## Labs

```bash
lab/plant_screen_recording.sh    # Lesson 2: ask for Screen Recording for Terminal
lab/cleanup_screen_recording.sh  # Lesson 2: reset it and remove the lab files

lab/build_peek.sh                # Lesson 3: build ad-hoc signed Peek, launch it
lab/build_peek.sh resign         # Lesson 3: rebuild + re-sign, so the grant no longer matches
lab/cleanup_peek.sh              # Lesson 3: reset Peek's grant, remove Peek and its files

lab/plant_automation.sh          # Lesson 4: Terminal asks Finder for the disk's name → prompt
lab/cleanup_automation.sh        # Lesson 4: explain or reset (see below)

lab/build_probe.sh               # Lesson 5: build the probe as a plain program and as an .app
lab/plant_launchagent.sh         # Lesson 5: run the plain probe once from launchd
lab/cleanup_probe.sh             # Lesson 5: unload the agent, remove the probe and its files
```

`tccutil reset AppleEvents BUNDLE_ID` resets every Automation grant that app
holds: there's no per-target reset. So while Terminal controls anything
besides Finder, `cleanup_automation.sh` only tells you to switch Finder off
in System Settings (the row stays, as a denial, and isn't flagged).
`--all-terminal-automation` resets all of Terminal's Automation, after
saying how many other entries (Terminal as the controller) that removes and
asking; the explain-only run keeps the lab marker so this still works
afterwards. Whether `tccutil` also resets rows where Terminal is the
*target* is undocumented and untested.

`tccutil reset` finds apps through Launch Services, so it can't reset a
deleted app's grant by bundle ID (`OSStatus error -10814`). `cleanup_peek.sh`
handles that by building a do-nothing stub with Peek's bundle ID, registering
it with `lsregister`, resetting, and removing the stub. Real-life lesson:
reset an app's grants before deleting it.

Safety rules:

- Labs never write to a TCC database. A grant is created only by a real
  macOS prompt and your own switch in System Settings, and removed with
  `tccutil reset SERVICE BUNDLE_ID`, always with the bundle ID.
- The plant script refuses if Terminal already has a Screen Recording entry,
  so it can't take over a grant you had before the lab. It writes a marker
  file; cleanup refuses to reset anything without it, shows when the lab was
  planted, and asks before resetting (answer no if you've since switched
  Terminal on yourself).
- The plant script runs only in Apple's Terminal: the grant goes to whichever
  app runs it, and cleanup resets only Terminal's.
- It refuses if `~/tccaudit-lab` already exists or is a symlink, so it can't
  overwrite your files. Cleanup deletes only the files the lab made, by name,
  refuses a symlinked folder, and removes the folder only if it's then empty.
- Peek (`com.tccaudit.lab.peek`, `~/Applications/TCCAuditPeek.app`) only
  counts the items in `~/Documents` and logs allowed/denied. `build_peek.sh`
  refuses if the app, `~/tccaudit-lab` or a Peek grant already exists.
  `cleanup_peek.sh` acts only on an app whose bundle ID is Peek's and that
  contains no symlinks, resets only Peek's Documents grant, and deletes files
  by name (no `rm -r`). If `tccutil` fails it stops and leaves the app so
  you can retry. `~/Applications` is removed only if the lab created it and
  it's empty.
- `plant_automation.sh` sends one Apple Event that only reads the startup
  disk's name. It refuses if Terminal already has a Finder entry (allowed or
  off): switch that one in System Settings instead.
- The Lesson 5 probe reads only the first 16 bytes of your user `TCC.db`
  (the `SQLite format 3` header), never a grant, and reports who TCC holds
  responsible for it. It creates no grant, so there's nothing to `tccutil
  reset`. The LaunchAgent (`com.tccaudit.lab.probe`) runs once at load.
  `cleanup_probe.sh` unloads only that label, removes its plist only if the
  plist's `Label` is the lab's, and deletes files by name.
- All lab scripts refuse to run as root.

## Tests

```bash
python3 -m unittest -v
```

Standard library only; runs on Apple's system Python 3.9. Tests never open the
real TCC databases.

The tests and a secret scan (Trivy) also run on every push in CI, defined in
[`.gitea/workflows/tests.yml`](.gitea/workflows/tests.yml). That workflow is
written for the self-hosted Gitea server I run at home, so it does not run on
GitHub.

## License

MIT. See [`LICENSE`](LICENSE).

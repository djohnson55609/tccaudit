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

**Status:** Lesson 1 done.

| Lesson | Topic | Status |
|--------|-------|--------|
| 1 | The user TCC database; Full Disk Access | done |
| 2 | The system database; what each service protects | |
| 3 | Code requirements: grants tied to signatures | |
| 4 | Automation (Apple Events) | |
| 5 | Inheritance and the attacker's view | |
| 6 | Snapshots and diff | |

## Requirement: Full Disk Access

macOS protects the TCC databases with TCC itself: reading them needs **Full
Disk Access** for the app you run `tccaudit` from (Terminal), and `sudo`
doesn't help. Grant it in System Settings → Privacy & Security → Full Disk
Access. Be aware of the trade-off: every program started from that terminal
inherits Full Disk Access. That grant is stored in the system database, which
`tccaudit` reads from Lesson 2 on, and is flagged there like any other.

## Usage

```bash
python3 tccaudit.py                 # every grant, with explanations
python3 tccaudit.py --brief         # hide the explanations
python3 tccaudit.py --json          # machine-readable output
python3 tccaudit.py --allowed-only  # hide denied entries
python3 tccaudit.py --only user     # just the user database
```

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
  Recording, Input Monitoring, Automation, …), `medium` (personal data and
  devices), `low`, or `internal` (Apple plumbing System Settings never shows).
  High risk first, internal last.
- **Client**: the bundle ID or program path the grant belongs to, and the app
  found on disk for it (searched in `/Applications`, `/System/Applications`,
  their `Utilities` folders, and `~/Applications`).
- **Status**: `allowed`/`denied` and why (`answered the prompt`, `set in
  System Settings`). Only numbers confirmed by observation are translated;
  others print as `value N` / `reason N`.
- **Signature** of the client: `apple`, `developer` (with signer), `adhoc`,
  `unsigned`, `missing`, `unknown`, or `not found` (no app found for the
  bundle ID: usually an Apple daemon; Lesson 3 tells these apart from deleted
  apps).
- **Flags** (allowed grants only; a denial is good news): ad-hoc signed or
  unsigned client, client in a temporary/shared folder (including the
  per-user `$TMPDIR` under `/var/folders`; case-insensitive), client in a
  hidden folder.

"Read-only" means the database contents: it is opened with SQLite's
`mode=ro` and never copied. If macOS keeps the live database in WAL mode,
SQLite still records its read position in the shared-memory `TCC.db-shm`
file, as any reader does.

## Tests

```bash
python3 -m unittest -v
```

Standard library only; runs on Apple's system Python 3.9. Tests never open the
real TCC databases.

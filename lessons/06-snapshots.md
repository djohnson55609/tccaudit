# Lesson 6: Snapshots, diff, and the Full Disk Access decision

## 1. Why a baseline

Five lessons taught `tccaudit` to *find* and *judge* grants. This last one
teaches it to notice what **changed**.

Grants pile up. Every Allow you've clicked since you set up this Mac is still
in the database, and none of them expire. After a few runs, the report is a
long list you've already read, and that's exactly where one new line hides:
a Screen Recording grant you don't remember giving, or Accessibility for a
helper you never installed on purpose. Tricking you into clicking Allow is
the easiest way an attacker gets a grant (Lesson 5), so a grant that's
*new since last week* deserves more attention than the forty that have been
there all year.

The fix is the same as in pershunt's Lesson 6: record a **baseline** while
you trust the Mac, then compare later runs against it.

## 2. What "the same grant" means

To compare two runs you need to say when a grant in run B is *the same*
grant as one in run A. TCC already answers that: the `access` table's
**primary key** is

```
(service, client, client_type, indirect_object_identifier)
```

One database can't hold two rows with the same key. So the key is the
grant's **identity**, and everything else is its **state**:

| Part | Columns | Example |
|---|---|---|
| identity | `service`, `client`, `client_type`, `indirect_object_identifier` | Documents folder, `com.tccaudit.lab.peek`, bundle ID, `UNUSED` |
| state | `auth_value`, `auth_reason`, `last_modified`, `csreq` | allowed, answered the prompt, 14:02, the requirement blob |

An identity only in the new run was **added**, one only in the baseline was
**removed**, and one in both with a different state **changed**.

`tccaudit` uses the same identity (plus which database it came from), but
its state also includes what it worked out *outside* the database: where
the app is, how it's signed, whether it still satisfies its requirement,
and its flags. Section 3.4 shows why that matters.

## 3. What you already know

| macOS | Windows | Linux |
|-------|---------|-------|
| A baseline of TCC grants, diffed later | Autoruns "Save" and "Compare"; exporting privacy settings and diffing them | AIDE or Tripwire baselines; `debsums` / `rpm -V` against the package database |
| The `access` primary key as identity | A registry key path | A file path in the AIDE database |
| Comparing the app on disk to the stored requirement | — | AIDE checking a file's hash, not just its name |

## 4. Lab: a baseline by hand

You don't need the new feature to understand it. You'll dump the user
database's identity and state columns to text files and compare them with
`diff`, which is the job `--diff` will do in plain words.

This lab reads your real grants and writes them to files. Those files are
private: a list of which apps hold Full Disk Access is a list of what to
borrow (Lesson 5). So they go in a folder only you can open, not in `/tmp`
and not in the repo.

### 4.1 A private folder and a dump command

```bash
mkdir -m 700 ~/tccaudit-snapshots
ls -ld ~/tccaudit-snapshots
```

The second line should start with `drwx------`.

Then define a small shell function for this Terminal window. It prints the
identity columns first, then the state, one grant per line, sorted by the
key so two dumps line up:

```bash
DB="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
tccdump() {
  sqlite3 -readonly -separator ' | ' "$DB" "
    select service, client, client_type, indirect_object_identifier,
           auth_value, auth_reason,
           datetime(last_modified, 'unixepoch', 'localtime'), hex(csreq)
    from access
    order by service, client, client_type, indirect_object_identifier;"
}
```

The function exists only in this window. If you close it, paste both
blocks again.

### 4.2 Baseline

```bash
cd ~/tccaudit-snapshots
tccdump > 0-baseline.txt
chmod 600 0-baseline.txt
wc -l 0-baseline.txt
```

Write down the line count. It's how many rows your user database has.

### 4.3 Add a grant

Build Peek again (Lesson 3's harmless app). It asks for your Documents
folder. **Allow** it.

```bash
cd ~/Projects/tccaudit
lab/build_peek.sh
```

After you clicked Allow:

```bash
cd ~/tccaudit-snapshots
tccdump > 1-added.txt
diff 0-baseline.txt 1-added.txt
```

**Predict first:** how many lines will `diff` print, and which?

You should see one line starting with `>` (only in the second file):
`kTCCServiceSystemPolicyDocumentsFolder | com.tccaudit.lab.peek | 0 | UNUSED | 2 | …`.
That's an **added** grant.

### 4.4 Replace the app, keep the grant

Re-sign Peek, as in Lesson 3. As far as TCC is concerned, it's now a
different program with the same bundle ID: an app replaced on disk.

```bash
cd ~/Projects/tccaudit
lab/build_peek.sh resign
cd ~/tccaudit-snapshots
tccdump > 2-resigned.txt
diff 1-added.txt 2-resigned.txt
```

**Predict first:** will `diff` show Peek's line as changed?

The answer (confirmed in your run) is **no output at all**. The database stores the
*requirement*, not the app. Replacing the app changes nothing in the row
until TCC next checks it (when the app asks again). A diff of the raw
database can't see a replaced app. `tccaudit` checks the app on disk
against the requirement on every run, so its diff will show Peek's check
going from `matches` to `does not match`, with a new flag. That's what the
new feature adds over `diff` on a dump.

### 4.5 Switch it off

Open **System Settings → Privacy & Security → Files and Folders**, find
**TCCAuditPeek**, and switch off **Documents Folder**.

```bash
tccdump > 3-off.txt
diff 2-resigned.txt 3-off.txt
```

**Predict first:** which columns change? (You did this by hand in
Lesson 1, 3.5.)

This is a **changed** grant: same identity, different state.

### 4.6 Clean up and compare with the baseline

```bash
cd ~/Projects/tccaudit
lab/cleanup_peek.sh
cd ~/tccaudit-snapshots
tccdump > 4-clean.txt
diff 0-baseline.txt 4-clean.txt
```

**Predict first:** is your database now back to the baseline?

If `diff` prints nothing, yes. If it prints lines that aren't Peek's, other
apps changed their grants while you worked (an app that asked for something,
an update, a `last_modified` bump). That's normal, and it's the other half
of the lesson: a diff tells you *what* changed, and you still decide whether
it's expected. Don't paste those lines into the chat; a count is enough.

### 4.7 Delete the dumps

The dumps hold the full contents of your user database, requirements
included. When you've written down your results:

```bash
rm ~/tccaudit-snapshots/0-baseline.txt ~/tccaudit-snapshots/1-added.txt \
   ~/tccaudit-snapshots/2-resigned.txt ~/tccaudit-snapshots/3-off.txt \
   ~/tccaudit-snapshots/4-clean.txt
```

Keep the folder: the real run will save `tccaudit` snapshots there.

### 4.8 What to send back

1. The baseline line count (4.2).
2. What `diff` printed in 4.3 (Peek's line is fine to paste).
3. Whether `diff` in 4.4 was empty. If not, what changed in Peek's line.
4. The `auth_value` and `auth_reason` numbers before and after 4.5.
5. Whether `diff` in 4.6 was empty. If not, only how many lines, and
   whether any of them were Peek's.
6. Anything that differed from this guide.

## 5. Where a baseline stops helping

- **The baseline can be edited by anything that runs as you.** Malware with
  your user's access can add its own grant to your baseline file, and then
  the diff shows nothing. Signing or hashing the file on the same Mac
  doesn't help: the same malware can re-hash it. AIDE's answer is to keep
  the baseline on read-only media. Yours: copy a baseline you care about
  off the Mac (a USB stick you then unplug, a printout), and compare the
  copy now and then.
- **With Full Disk Access, that includes the TCC database itself.** Public
  research has shown that Full Disk Access lets a program change the *user*
  TCC database on recent macOS versions, which is part of why FDA counts as
  "every other grant too". The system database is protected by SIP as well.
  This project doesn't test it; it never writes to either database.
- **A diff only covers what you run it on.** Run it now and then; there's no
  schedule in `tccaudit` on purpose. A LaunchAgent that runs it would be
  persistence (pershunt would flag it), and it would need Full Disk Access
  of its own, which is the problem the next section is about.

## 6. The Full Disk Access decision

This comes **after** the real run of this lesson (the real run needs FDA).
On 2026-12-04, you gave Terminal Full Disk Access so `tccaudit` and
`sqlite3` could read the databases. Since then, this project has shown what
that means:

- Lesson 2: `tccaudit` flags it: "a terminal with Full Disk Access".
- Lesson 5: *everything* started from Terminal inherits it, without being
  asked: scripts, installers, `npm`/`pip` install hooks, `curl … | sh`, and
  any AI agent running in your shell. The probe proved it (runs 1 and 2).
- Lesson 6: with FDA, a program can likely change your user TCC database
  too.

The options:

| Option | What you keep | What it costs |
|---|---|---|
| **A. Keep FDA on Terminal** | `tccaudit`, `sqlite3` labs and diffs work any time | Everything you run in Terminal can read all your protected data, every day |
| **B. Turn it off; turn it on only to audit** | Normal Terminal use is no longer a skeleton key | Two clicks and a Terminal restart each time; `tccaudit` reports "skipped" while it's off (it doesn't crash) |
| **C. Turn it off for good** | The smallest attack surface | No more TCC audits from Terminal; Lesson 5's "What runs with borrowed grants" list loses its biggest item |

For B or C: **System Settings → Privacy & Security → Full Disk Access**,
switch off **Terminal**, then quit and reopen Terminal (a running Terminal
keeps the access it started with). Check it with:

```bash
cd ~/Projects/tccaudit
python3 tccaudit.py --only user --brief
```

It should say `skipped: … grant Full Disk Access to your terminal …`.

A tip if you pick B: a `--diff` against your baseline is the quickest audit,
so turn FDA on, restart Terminal, run `--diff`, and turn it off again. If
you forget the restart, `--diff` says "Nothing compared" and exits with
code 3. That's not a clean result; nothing was looked at.

Tell the chat which option you chose and why. It goes in the spec as the
project's last decision.

## 7. Check yourself

1. Why is a grant that's *new since your baseline* a stronger signal than a
   grant that merely exists?
2. What four columns make up a grant's identity, and why can't one database
   have two rows with the same four values?
3. A grant is in both runs, but its `auth_value` went from 2 to 0. Added,
   removed, or changed? Is that good news or bad news?
4. Why did the raw `diff` in 4.4 miss the replaced app, and how does
   `tccaudit --diff` catch it?
5. You took a baseline without Full Disk Access, then one with it. Why must
   a diff of those two *not* report every grant as added?
6. Why doesn't a hash of your baseline, stored next to it, protect it from
   malware running as you?
7. Which FDA option did you pick, and what would make you change your mind?

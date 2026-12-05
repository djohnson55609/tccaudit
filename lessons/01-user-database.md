# Lesson 1: The user TCC database

## 1. What it is

On Linux, if a process runs as root it can read any file and open any
device. On Windows, an elevated admin process is nearly the same. macOS adds
a layer on top of that: **TCC** (Transparency, Consent and Control).

TCC guards things that are private to *you* rather than to the system: the
camera, the microphone, screen recording, keystroke monitoring, controlling
other apps, your Desktop, Documents and Downloads folders, Photos, Contacts,
Calendars, Mail and Messages data, and more. Before an app can use one of
these, macOS asks: you see the familiar *"App" would like to access…*
prompt. Your answer is stored, so you're asked only once.

Three parts make this work:

- **`tccd`**, a background daemon that answers "may this process do this?"
  Every protected API checks with it. There's one `tccd` for your login
  session and one for the system.
- **Two databases** where the answers are stored:

  | Database | Path | Holds |
  |----------|------|-------|
  | User | `~/Library/Application Support/com.apple.TCC/TCC.db` | your choices for Camera, Microphone, Files & Folders, Photos, Contacts, Automation, … |
  | System | `/Library/Application Support/com.apple.TCC/TCC.db` | machine-wide grants: Full Disk Access, Accessibility, Screen Recording, Input Monitoring, … (Lesson 2) |

- **System Settings → Privacy & Security**, which is a view onto both.

The key idea: **root is not enough.** A process running as root still needs a
TCC grant to read your Messages or record the screen. That's why attackers
care about TCC grants more than about root.

## 2. What you already know

| macOS | Windows | Linux |
|-------|---------|-------|
| Privacy & Security → Camera, Microphone, Files & Folders | Settings → Privacy & security → "Let apps access your camera" … | Flatpak portals (a sandboxed app asks for camera or files through a desktop prompt) |
| The prompt "App would like to access…" | The UAC prompt, and the camera/mic permission prompt | The portal's file chooser / permission dialog |
| TCC is enforced even for root | UAC protects admin, but SYSTEM can do anything | AppArmor/SELinux can confine root, if configured |
| `tccutil reset` | Reset app permissions in Settings | `flatpak permission-reset` |

The closest match is **AppArmor/SELinux applied to private data instead of
system files**, with the user answering the policy questions through prompts.

## 3. Lab: look inside your own database

Every command below is one you type yourself. In this lesson you only
**read** the database. You'll make one change, through System Settings (the
supported way), and undo it.

### 3.1 Why was it blocked?

Before you gave Terminal Full Disk Access, this failed:

```bash
sqlite3 "$HOME/Library/Application Support/com.apple.TCC/TCC.db" ".tables"
```

with `authorization denied`. Now look at the file's ordinary Unix
permissions:

```bash
ls -l "$HOME/Library/Application Support/com.apple.TCC/"
```

- The quotes are needed because the path contains a space.
- `-rw-r--r--`, owned by you: by Unix rules, you can read it.

So the block didn't come from file permissions. It came from macOS's privacy
layer, which protects the TCC database **with TCC itself**: only processes
holding Full Disk Access may read it. `sudo` wouldn't have helped, because
root is subject to the same rule. On Linux, the closest thing is an SELinux
policy that denies root a file.

Now open **System Settings → Privacy & Security → Full Disk Access**. Terminal
is in the list and switched on. That switch is the only reason the rest of
this lab works.

### 3.2 Open it read-only

To save typing, put the path in a variable first:

```bash
TCCDB="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
sqlite3 -readonly "$TCCDB"
```

- `sqlite3` is the SQLite command-line client that ships with macOS.
- `-readonly` opens the file so nothing can be changed, even by a typing
  mistake. Use it every time in this course.

You're now at the `sqlite>` prompt. Commands starting with `.` belong to
`sqlite3` itself. Everything else is SQL and ends with `;`.

```sql
.tables
.schema access
select * from admin;
```

- `.tables` lists the tables. `access` is the one that matters: one row per
  grant.
- `.schema access` shows its columns.
- `admin` holds the schema version (`version|30` on macOS 15). Apple changes
  the columns between macOS versions, so tools must check what's there.

### 3.3 Read the grants

Make the output readable, then ask for the important columns:

```sql
.headers on
.mode column
select service, client, client_type, auth_value, auth_reason,
       datetime(last_modified, 'unixepoch', 'localtime') as changed
from access
order by service;
```

What the columns mean:

| Column | Meaning |
|--------|---------|
| `service` | What is protected, e.g. `kTCCServiceCamera`, `kTCCServiceSystemPolicyDownloadsFolder` |
| `client` | Who the grant is for: a bundle ID (`com.example.app`) or a full path |
| `client_type` | `0` = `client` is a bundle ID, `1` = it's a path to a program (a command-line tool has no bundle ID) |
| `auth_value` | The answer: allowed, denied, or something in between |
| `auth_reason` | *Why* it has that answer: you clicked a prompt, you flipped a switch in Settings, the system decided, … |
| `last_modified` | When it was last set, in Unix seconds (`datetime(...)` converts it) |
| `csreq` | A binary "code requirement" that ties the grant to the app's signature (Lesson 3) |
| `indirect_object_identifier` | For Automation only: the app being controlled (Lesson 4). `UNUSED` otherwise |

The meanings of the `auth_value` and `auth_reason` numbers aren't officially
documented. In step 3.5 you'll work some of them out yourself.

### 3.4 What System Settings doesn't show you

```sql
select service, count(*) as n from access group by service order by n desc;
```

You'll probably see services like `kTCCServiceLiverpool` and
`kTCCServiceUbiquity` near the top. These are Apple-internal (iCloud and
CloudKit plumbing), and System Settings never lists them. Now find the rows
that *do* appear in System Settings:

```sql
select service, client, auth_value from access
where service like '%Folder' or service in ('kTCCServicePhotos', 'kTCCServiceAppleEvents');
```

Compare them with **Privacy & Security → Files and Folders**,
**→ Photos** and **→ Automation**. Each switch you see there is one of
these rows.

### 3.5 Predict, then observe

Pick one entry under **Privacy & Security → Files and Folders**, for an app
that isn't running right now. Write down its app name, the folder, and the
`auth_value`/`auth_reason` your query showed for it.

**Predict:** when you switch it off, what will change in its row?

Switch it off, then re-run (still in `sqlite3`) with the bundle ID you saw:

```sql
select service, client, auth_value, auth_reason,
       datetime(last_modified, 'unixepoch', 'localtime') as changed
from access where client = 'PUT.BUNDLE.ID.HERE';
```

Write down the new numbers. **Switch it back on** and run the query once more.
Write those numbers down too.

You now have evidence for what at least two `auth_value` numbers and one or
two `auth_reason` numbers mean on *your* Mac. `tccaudit` will translate only
the numbers you've confirmed, and show the others as plain numbers rather
than guess. Bring your three sets of numbers back to the chat.

Leave `sqlite3` with `.quit`.

### 3.6 `tccutil`: the only built-in command

```bash
tccutil
```

It prints `Usage: tccutil reset SERVICE [BUNDLE_ID]`. Apple ships a tool that
can *reset* grants, but none that can *list* them. To see what's granted, you
either click through System Settings page by page or read the database, which
is what `tccaudit` will do. (Don't run `tccutil reset` now. Without a bundle
ID it wipes that service's grants for every app.)

### 3.7 A peek at the system database

Full Disk Access is a system-wide grant, so it lives in the other database:

```bash
sqlite3 -readonly "/Library/Application Support/com.apple.TCC/TCC.db" \
  "select client, auth_value, auth_reason from access where service = 'kTCCServiceSystemPolicyAllFiles';"
```

You should find `com.apple.Terminal` there, with the same `auth_value` as the
allowed rows you saw in your own database. Look at its `auth_reason` too:
you switched Terminal on in System Settings, so compare it with what you
recorded in step 3.5.

If you get `unable to open database file` here, check the path's spelling.
SQLite gives that same error for a misspelled path as for a blocked one. Lesson 2 covers this database
properly.

## 4. The attacker's view

- **Grants beat root.** Root can install a LaunchDaemon (pershunt, Lesson 2)
  but still can't read your Messages, record your screen, or log your keys
  without a TCC grant. So attackers look for apps that already hold grants,
  or trick you into clicking "Allow" for an app with a convincing name.
- **Full Disk Access is the master key.** It covers every protected file,
  including the TCC databases themselves. Whoever holds it can read Mail,
  Messages, Safari history and the list of everyone else's grants.
- **Grants are inherited.** Terminal now has FDA, so every program you start
  from Terminal gets it too: `sqlite3`, `python3`, any script you download
  and run, and the Claude Code session running inside Terminal. TCC gives
  the grant to the *responsible* app (Terminal), not to each tool. Lesson 5
  goes deep on this. For now: a terminal with FDA means "everything I run
  here can read everything".
- **Reading the database is recon.** An attacker with FDA reads `TCC.db`
  first to learn which apps hold which grants, and therefore which app is
  worth hijacking.

Defender's view: System Settings shows each permission on a separate page and
hides Apple's internal services and the code-requirement details. A tool that
lists every grant in one place, with who signed each app, fills that gap.

## 5. Check yourself

1. Your user `TCC.db` is owned by you and is `-rw-r--r--`. Why couldn't you
   read it, and why wouldn't `sudo` have helped?
2. What's the difference between `client_type` 0 and 1, and what kind of
   program would get type 1?
3. Which grants live in the user database, and which in the system one?
   Name two of each.
4. What did switching a Files and Folders entry off change in its row?
5. Terminal has Full Disk Access. You download a script and run it in
   Terminal. What can the script read, and why?

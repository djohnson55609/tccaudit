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

**Status:** Lesson 1 in progress.

## Requirement: Full Disk Access

macOS protects the TCC databases with TCC itself: reading them needs **Full
Disk Access** for the app you run `tccaudit` from (Terminal), and `sudo`
doesn't help. Grant it in System Settings → Privacy & Security → Full Disk
Access. Be aware of the trade-off: every program started from that terminal
inherits Full Disk Access. `tccaudit` flags this grant like any other.

## Usage

```bash
python3 tccaudit.py
```

## Tests

```bash
python3 -m unittest -v
```

Standard library only; runs on Apple's system Python 3.9. Tests never open the
real TCC databases.

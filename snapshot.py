"""Save a baseline of every grant, and diff a later run against it (Lesson 6).

A single run says what's granted now; a baseline plus a later run says what
was granted, changed or revoked since. A grant you don't remember giving is
easier to spot as one "Added" line than as one row in a hundred.

Snapshots list which apps hold which grants: that is private, so they're
written 0600 and never over an existing file. A snapshot can also be edited
by anything running as you, so everything read back from one is checked
for shape and printed only through report._clean.
"""

import dataclasses
import json
import os
import stat as stat_mod
from collections import namedtuple
from datetime import datetime
from typing import Callable, List, Optional

from finding import Grant, Section
from report import _clean, _format_grant

FORMAT = "tccaudit-snapshot"
VERSION = 1
MAX_BYTES = 50 * 1024 * 1024

# Which grant it is: the access table's primary key, plus the database.
IDENTITY = ("database", "service", "client", "client_type", "target")

# What makes the same grant "changed". Not service_label or risk: those come
# from tccaudit's own tables, so a tool update would look like a change.
COMPARE_FIELDS = ("allowed", "reason", "last_modified", "client_path",
                  "signature", "signer", "requirement", "requirement_check",
                  "target_path", "target_requirement", "target_check",
                  "runtime", "entitlements", "electron", "flags", "error")

_LIST_FIELDS = ("entitlements", "flags")
_GRANT_FIELDS = [f for f in dataclasses.fields(Grant)]

Change = namedtuple("Change", "old new fields")
DiffResult = namedtuple("DiffResult", "added removed changed not_compared compared")


class SnapshotError(Exception):
    """A snapshot that can't be written or read; the message says why."""


def snapshot_data(sections: List[Section], now: Optional[datetime] = None) -> dict:
    now = now or datetime.now()
    return {"format": FORMAT, "version": VERSION,
            "taken": now.strftime("%Y-%m-%d %H:%M"),
            "sections": [s.to_dict() for s in sections]}


def _count(data: dict) -> int:
    return sum(len(s["grants"]) for s in data["sections"])


def save_snapshot(sections: List[Section], path: str,
                  now: Optional[datetime] = None,
                  write: Callable = os.write) -> int:
    """Write a new snapshot file; return how many grants it holds."""
    data = snapshot_data(sections, now)
    # Serialise first, so an error can't leave half a file behind.
    payload = json.dumps(data, indent=2).encode("utf-8")
    try:
        # O_EXCL: never replace an existing baseline, and (with O_CREAT)
        # refuse any symlink at the path, dangling or not.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600)
    except FileExistsError:
        raise SnapshotError("{} already exists; choose a new name, or delete "
                            "the old file first".format(path))
    except (OSError, ValueError) as e:
        raise SnapshotError("cannot write {}: {}".format(
            path, getattr(e, "strerror", None) or e))
    try:
        os.fchmod(fd, 0o600)  # the umask can only take bits away; be sure
        view = memoryview(payload)
        while view:
            view = view[write(fd, view):]
    except OSError as e:
        os.close(fd)
        try:
            os.unlink(path)
        except OSError:
            pass
        raise SnapshotError("cannot write {}: {}".format(path, e.strerror or e))
    os.close(fd)
    return _count(data)


def _read_bytes(path: str, max_bytes: int) -> bytes:
    try:
        # O_NONBLOCK: opening a FIFO someone put at this path can't hang us.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except (OSError, ValueError) as e:
        raise SnapshotError("cannot open {}: {}".format(
            path, getattr(e, "strerror", None) or e))
    try:
        if not stat_mod.S_ISREG(os.fstat(fd).st_mode):
            raise SnapshotError("{} is not a regular file".format(path))
        chunks, size = [], 0
        while size <= max_bytes:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        if size > max_bytes:
            raise SnapshotError("{} is too big for a snapshot (over {} bytes)".format(
                path, max_bytes))
        return b"".join(chunks)
    except OSError as e:
        raise SnapshotError("cannot read {}: {}".format(path, e.strerror or e))
    finally:
        os.close(fd)


def _small_int(text: str) -> int:
    # Python 3.9 has no limit on int() digits, and a huge one is slow.
    if len(text) > 20:
        raise ValueError("number too long")
    return int(text)


def _is_str_list(v) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _valid_value(name: str, value) -> bool:
    if name == "runtime":
        return value is None or isinstance(value, bool)
    if name in _LIST_FIELDS:
        return _is_str_list(value)
    if name == "electron":
        return isinstance(value, dict) and all(
            isinstance(k, str) and (v is None or isinstance(v, bool))
            for k, v in value.items())
    return isinstance(value, str)


def _clean_grant(raw, where: str) -> dict:
    """Keep only Grant's fields, each of the right type; fill missing ones."""
    if not isinstance(raw, dict):
        raise SnapshotError("{}: a grant is not an object".format(where))
    out = Grant(database="", service="").to_dict()
    for f in _GRANT_FIELDS:
        if f.name in raw:
            if not _valid_value(f.name, raw[f.name]):
                raise SnapshotError("{}: field '{}' has the wrong type".format(
                    where, f.name))
            out[f.name] = raw[f.name]
    return out


def _check_section(raw, index: int) -> dict:
    where = "section {}".format(index + 1)
    if not isinstance(raw, dict):
        raise SnapshotError("{} is not an object".format(where))
    key = raw.get("key")
    if not isinstance(key, str):
        raise SnapshotError("{}: 'key' must be text".format(where))
    skipped = raw.get("skipped", "")
    if not isinstance(skipped, str):
        raise SnapshotError("{}: 'skipped' must be text".format(where))
    grants = raw.get("grants")
    if not isinstance(grants, list):
        raise SnapshotError("{}: 'grants' must be a list".format(where))
    return {"key": key, "skipped": skipped,
            "grants": [_clean_grant(g, "{}, grant {}".format(where, i + 1))
                       for i, g in enumerate(grants)]}


def load_snapshot(path: str, max_bytes: int = MAX_BYTES) -> dict:
    raw = _read_bytes(path, max_bytes)
    try:
        data = json.loads(raw.decode("utf-8"), parse_int=_small_int)
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise SnapshotError("{} is not valid JSON: {}".format(path, e))
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise SnapshotError("{} is not a tccaudit snapshot".format(path))
    version = data.get("version")
    if type(version) is not int or version != VERSION:
        raise SnapshotError("{}: unsupported snapshot version {!r}".format(
            path, version))
    if not isinstance(data.get("taken"), str):
        raise SnapshotError("{}: 'taken' must be text".format(path))
    if not isinstance(data.get("sections"), list):
        raise SnapshotError("{}: 'sections' must be a list".format(path))
    sections = [_check_section(s, i) for i, s in enumerate(data["sections"])]
    seen = set()  # a set, not list.count(): a tampered file can't make this slow
    for s in sections:
        if s["key"] in seen:
            raise SnapshotError("{}: section '{}' appears twice".format(path, s["key"]))
        seen.add(s["key"])
    return {"format": FORMAT, "version": VERSION, "taken": data["taken"],
            "sections": sections}


def _identity(g: dict) -> tuple:
    return tuple(g.get(k, "") for k in IDENTITY)


def _material(g: dict) -> dict:
    return {k: g.get(k) for k in COMPARE_FIELDS}


def _diff_grants(old_g: List[dict], new_g: List[dict], result: DiffResult) -> None:
    old, new = {}, {}
    for g in old_g:
        old.setdefault(_identity(g), []).append(g)
    for g in new_g:
        new.setdefault(_identity(g), []).append(g)
    for ident in dict.fromkeys([_identity(g) for g in new_g]
                               + [_identity(g) for g in old_g]):
        o, n = old.get(ident, []), new.get(ident, [])
        if len(o) == 1 and len(n) == 1:
            fields = [k for k in COMPARE_FIELDS if o[0].get(k) != n[0].get(k)]
            if fields:
                result.changed.append(Change(o[0], n[0], fields))
            continue
        # Several grants with one identity (only a hand-edited snapshot can do
        # that) can't be paired 1:1: match by value and never drop one.
        # Pure adds and removes (one side empty) also land here.
        unmatched = list(n)
        unmatched_material = [_material(g) for g in n]
        for og in o:
            om = _material(og)
            if om in unmatched_material:
                i = unmatched_material.index(om)
                unmatched.pop(i)
                unmatched_material.pop(i)
            else:
                result.removed.append(og)
        result.added.extend(unmatched)


def diff_snapshots(old_data: dict, new_data: dict) -> DiffResult:
    result = DiffResult([], [], [], [], [])
    old = {s["key"]: s for s in old_data["sections"]}
    new = {s["key"]: s for s in new_data["sections"]}
    for key in dict.fromkeys(list(new) + list(old)):
        o, n = old.get(key), new.get(key)
        why = ""
        if o is None:
            why = "not in the baseline"
        elif n is None:
            why = "not read in this run"
        elif o.get("skipped"):
            why = "skipped in the baseline: " + o["skipped"]
        elif n.get("skipped"):
            why = "skipped in this run: " + n["skipped"]
        if why:
            # Comparing a skipped section would report every grant as
            # added or removed.
            result.not_compared.append(
                "{} database: not compared ({})".format(key, why))
            continue
        result.compared.append(key)
        _diff_grants(o["grants"], n["grants"], result)
    return result


def _grant(d: dict) -> Grant:
    return Grant(**{f.name: d[f.name] for f in _GRANT_FIELDS if f.name in d})


def _render(d: dict) -> List[str]:
    lines = _format_grant(_grant(d))
    lines[0] += "  [{} database]".format(_clean(d.get("database", "")))
    return lines


def _show(value) -> str:
    if value is None or value == [] or value == {}:
        return "(none)"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value == "":
        return "(empty)"
    if isinstance(value, list):
        return ", ".join(value)
    if isinstance(value, dict):
        return ", ".join("{}={}".format(k, _show(v)) for k, v in sorted(value.items()))
    return str(value)


def _changed_lines(change: Change) -> List[str]:
    new = change.new
    name = "{}: {}".format(new.get("service_label") or new.get("service"),
                           new.get("client"))
    if new.get("target"):
        name += " -> " + new["target"]
    lines = ["  " + _clean(name) + "  [{} database]".format(
        _clean(new.get("database", "")))]
    for field in change.fields:
        old_v, new_v = change.old.get(field), new.get(field)
        if field == "flags":
            lines.extend("    new flag: " + _clean(f) for f in new_v if f not in old_v)
            lines.extend("    flag gone: " + _clean(f) for f in old_v if f not in new_v)
        else:
            lines.append("    {}: {} -> {}".format(field, _clean(_show(old_v)),
                                                   _clean(_show(new_v))))
    return lines


def format_diff(diff: DiffResult, baseline: str, taken: str) -> str:
    lines = ["== Changes since {} (taken {}) ==".format(_clean(baseline),
                                                       _clean(taken))]
    lines.extend("  ! " + _clean(note) for note in diff.not_compared)
    lines.append("")
    if not diff.compared:
        # Never "No changes." when nothing was looked at: under FDA option B
        # that would be a false all-clear.
        lines.extend(["Nothing compared: no database was read in both runs.", ""])
    elif not (diff.added or diff.removed or diff.changed):
        lines.extend(["No changes.", ""])
    for title, grants in (("Added:", diff.added), ("Removed:", diff.removed)):
        if grants:
            lines.append(title)
            for g in grants:
                lines.extend(_render(g))
                lines.append("")
    if diff.changed:
        lines.append("Changed:")
        for change in diff.changed:
            lines.extend(_changed_lines(change))
            lines.append("")
    lines.append("{} added, {} removed, {} changed.".format(
        len(diff.added), len(diff.removed), len(diff.changed)))
    return "\n".join(lines) + "\n"


def diff_to_json(diff: DiffResult, baseline: str, taken: str) -> str:
    return json.dumps({
        "baseline": baseline, "taken": taken,
        "compared": diff.compared, "not_compared": diff.not_compared,
        "added": diff.added, "removed": diff.removed,
        "changed": [{"old": c.old, "new": c.new, "fields": c.fields}
                    for c in diff.changed],
    }, indent=2)

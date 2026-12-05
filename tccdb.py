"""Read the `access` table of a TCC database, strictly read-only."""

import os
import sqlite3
import stat as stat_mod
from typing import Callable, List
from urllib.parse import quote

USER_DB = os.path.join("Library", "Application Support", "com.apple.TCC", "TCC.db")
SYSTEM_DB = "/Library/Application Support/com.apple.TCC/TCC.db"

FDA_HINT = ("grant Full Disk Access to your terminal (System Settings → "
            "Privacy & Security → Full Disk Access) to read this")

# Without these a row can't be understood at all.
REQUIRED = ("service", "client", "client_type", "auth_value", "auth_reason")
# Apple adds and drops these between macOS versions; missing ones become None.
OPTIONAL = ("auth_version", "csreq", "policy_id", "indirect_object_identifier_type",
            "indirect_object_identifier", "indirect_object_code_identity",
            "flags", "last_modified")


class TCCDBError(Exception):
    """The database couldn't be read; the message says why."""


# SQLite's "unable to open" covers missing FDA but also a WAL database whose
# -shm file can't be created read-only, so name both causes.
UNABLE_HINT = ("no Full Disk Access, or not a usable database; if it's the "
               "former, " + FDA_HINT)


def read_access(path: str, connect: Callable = sqlite3.connect,
                stat: Callable = os.stat) -> List[dict]:
    """Return every row of `access` as a dict, sorted by (service, client)."""
    # Check the file ourselves first: SQLite says "unable to open" both for
    # a missing file and for a blocked one, and os.path.exists would hide
    # the PermissionError macOS raises when Full Disk Access is missing.
    try:
        info = stat(path)
    except FileNotFoundError:
        raise TCCDBError("not found: {}".format(path))
    except PermissionError:
        raise TCCDBError("blocked by macOS privacy protection: " + FDA_HINT)
    except (OSError, ValueError) as e:
        # e.g. a parent that is a file, a symlink loop, a NUL in the path.
        raise TCCDBError("cannot read {}: {}".format(path, e))
    if not stat_mod.S_ISREG(info.st_mode):
        raise TCCDBError("not a file: {}".format(path))

    # mode=ro: SQLite refuses every write on this connection. The URI form
    # needs the path percent-encoded ("Application Support" has a space),
    # and a leading "//" would be read as a host name, so collapse it.
    if path.startswith("//"):
        path = "/" + path.lstrip("/")
    uri = "file:{}?mode=ro".format(quote(path))
    conn = None
    try:
        conn = connect(uri, uri=True)
        # One row with invalid UTF-8 must not hide every other grant;
        # report.py escapes the replacement character like any other.
        conn.text_factory = lambda b: b.decode("utf-8", "replace")
        columns = {row[1] for row in conn.execute("PRAGMA table_info(access)")}
        missing = [c for c in REQUIRED if c not in columns]
        if missing:
            raise TCCDBError("unexpected schema in {}: no {}".format(
                path, ", ".join(missing)))
        present = list(REQUIRED) + [c for c in OPTIONAL if c in columns]
        cursor = conn.execute("SELECT {} FROM access ORDER BY service, client".format(
            ", ".join(present)))
        rows = []
        for values in cursor:
            row = dict.fromkeys(OPTIONAL)
            row.update(zip(present, values))
            rows.append(row)
        return rows
    except sqlite3.Error as e:
        message = str(e)
        if "authorization denied" in message:
            raise TCCDBError("{}: {}".format(message, FDA_HINT))
        if "unable to open" in message:
            raise TCCDBError("{}: {}".format(message, UNABLE_HINT))
        raise TCCDBError("cannot read {}: {}".format(path, message))
    finally:
        if conn is not None:
            conn.close()


REDIRECT_WHY = ("the database read here may not be the one macOS uses "
                "(old TCC bypasses redirected it this way)")


def redirect_notes(db_path: str, islink: Callable = os.path.islink,
                   ismount: Callable = os.path.ismount) -> List[str]:
    """Lesson 5: is the database, or a folder above it up to Library,
    a symlink or a mount point? Only reads file metadata."""
    tcc = os.path.dirname(db_path)
    support = os.path.dirname(tcc)
    library = os.path.dirname(support)
    notes = []
    for path in (db_path, tcc, support, library):
        try:
            if islink(path):
                notes.append("{} is a symlink: {}".format(path, REDIRECT_WHY))
            elif path != db_path and ismount(path):
                notes.append("{} is a mount point: {}".format(path, REDIRECT_WHY))
        except (OSError, ValueError):
            pass
    return notes

"""Read the `access` table of a TCC database, strictly read-only."""

import os
import sqlite3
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


def _blocked(message: str) -> bool:
    return "authorization denied" in message or "unable to open" in message


def read_access(path: str, connect: Callable = sqlite3.connect,
                stat: Callable = os.stat) -> List[dict]:
    """Return every row of `access` as a dict, sorted by (service, client)."""
    # Check the file ourselves first: SQLite says "unable to open" both for
    # a missing file and for a blocked one, and os.path.exists would hide
    # the PermissionError macOS raises when Full Disk Access is missing.
    try:
        stat(path)
    except FileNotFoundError:
        raise TCCDBError("not found: {}".format(path))
    except PermissionError:
        raise TCCDBError("blocked by macOS privacy protection: " + FDA_HINT)

    # mode=ro: SQLite refuses every write on this connection. The URI form
    # needs the path percent-encoded ("Application Support" has a space).
    uri = "file:{}?mode=ro".format(quote(path))
    conn = None
    try:
        conn = connect(uri, uri=True)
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
        if _blocked(message):
            raise TCCDBError("{}: {}".format(message, FDA_HINT))
        raise TCCDBError("cannot read {}: {}".format(path, message))
    finally:
        if conn is not None:
            conn.close()

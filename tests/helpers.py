"""Build fake TCC databases for tests. Never touches the real ones."""

import sqlite3
from typing import Dict, List, Optional

# Copied verbatim from `.schema access` on macOS 15.8.3 (admin version 30).
ACCESS_SCHEMA = (
    "CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, "
    "client_type INTEGER NOT NULL, auth_value INTEGER NOT NULL, "
    "auth_reason INTEGER NOT NULL, auth_version INTEGER NOT NULL, csreq BLOB, "
    "policy_id INTEGER, indirect_object_identifier_type INTEGER, "
    "indirect_object_identifier TEXT NOT NULL DEFAULT 'UNUSED', "
    "indirect_object_code_identity BLOB, flags INTEGER, "
    "last_modified INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER)), "
    "pid INTEGER, pid_version INTEGER, boot_uuid TEXT NOT NULL DEFAULT 'UNUSED', "
    "last_reminded INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER)), "
    "PRIMARY KEY (service, client, client_type, indirect_object_identifier))"
)

# An imagined older layout: only the core columns.
OLD_SCHEMA = (
    "CREATE TABLE access (service TEXT NOT NULL, client TEXT NOT NULL, "
    "client_type INTEGER NOT NULL, auth_value INTEGER NOT NULL, "
    "auth_reason INTEGER NOT NULL)"
)

DEFAULTS = {"client_type": 0, "auth_value": 2, "auth_reason": 2,
            "auth_version": 1}


def make_db(path: str, rows: List[Dict], schema: Optional[str] = None) -> None:
    """Create a TCC-like database at `path` holding `rows`."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(schema or ACCESS_SCHEMA)
        for row in rows:
            full = dict(DEFAULTS)
            full.update(row)
            if schema == OLD_SCHEMA:
                full = {k: v for k, v in full.items()
                        if k in ("service", "client", "client_type",
                                 "auth_value", "auth_reason")}
            cols = ", ".join(full)
            marks = ", ".join("?" for _ in full)
            conn.execute("INSERT INTO access ({}) VALUES ({})".format(cols, marks),
                         list(full.values()))
        conn.commit()
    finally:
        conn.close()

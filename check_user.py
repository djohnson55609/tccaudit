"""Lesson 1: grants in the user's own TCC database."""

import os
from datetime import datetime
from typing import Callable, Dict, List, Optional, Tuple

import clients
import services
from finding import Grant, Section
from signing import ADHOC, UNSIGNED, check_signature
from tccdb import USER_DB, TCCDBError, read_access

FLAG_ADHOC = "ad-hoc signed client"
FLAG_UNSIGNED = "unsigned client"
FLAG_TEMP_DIR = "client in temporary or shared folder"
FLAG_HIDDEN_DIR = "client in hidden folder"

NOT_FOUND = "not found"

# Lower case: the default macOS file system ignores case. /var/folders holds
# each user's $TMPDIR, where downloaded tools are often unpacked and run.
TEMP_PREFIXES = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/",
                 "/var/folders/", "/private/var/folders/", "/users/shared/")

USER_EXPLANATION = (
    "Your answers to privacy prompts, stored in "
    "~/Library/Application Support/com.apple.TCC/TCC.db: camera, microphone, "
    "your Desktop, Documents and Downloads folders, Photos, Contacts, "
    "Automation and more. macOS protects this file with TCC itself, so even "
    "root can't read it without Full Disk Access. Windows: Settings → Privacy "
    "& security app permissions. Linux: Flatpak portal permissions."
)


def _date(ts) -> str:
    if ts is None:
        return ""
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
    except (OverflowError, OSError, ValueError, TypeError):
        return str(ts)


def path_flags(path: str) -> List[str]:
    flags = []
    if path.lower().startswith(TEMP_PREFIXES):
        flags.append(FLAG_TEMP_DIR)
    # Only folders count: a hidden file name alone is common for dotfiles.
    if any(part.startswith(".") for part in path.split("/")[:-1] if part):
        flags.append(FLAG_HIDDEN_DIR)
    return flags


def rows_to_grants(rows: List[dict], database: str, signer: Callable,
                   index: Dict[str, str]) -> List[Grant]:
    signatures: Dict[str, Tuple[str, str]] = {}
    grants = []
    for row in rows:
        service = str(row["service"])
        client = str(row["client"])
        target = row.get("indirect_object_identifier")
        g = Grant(
            database=database,
            service=service,
            service_label=services.label(service),
            risk=services.risk(service),
            client=client,
            client_type=clients.type_name(row["client_type"]),
            target="" if target in (None, "UNUSED") else str(target),
            allowed=services.describe_value(row["auth_value"]),
            reason=services.describe_reason(row["auth_reason"]),
            last_modified=_date(row.get("last_modified")),
            client_path=clients.resolve(client, row["client_type"], index),
        )
        if g.client_path:
            # Many grants share one app; codesign is slow, so ask once.
            if g.client_path not in signatures:
                signatures[g.client_path] = signer(g.client_path)
            g.signature, g.signer = signatures[g.client_path]
        else:
            # Usually an Apple daemon with no app folder. Telling that apart
            # from a deleted app needs the stored requirement (Lesson 3).
            g.signature = NOT_FOUND

        # A denial is good news: never flag it.
        if services.is_allowed(row["auth_value"]):
            if g.signature == ADHOC:
                g.flags.append(FLAG_ADHOC)
            elif g.signature == UNSIGNED:
                g.flags.append(FLAG_UNSIGNED)
            if row["client_type"] == 1:
                g.flags.extend(path_flags(client))
        grants.append(g)

    order = {tier: i for i, tier in enumerate(services.TIERS)}
    # sorted() is stable, so rows keep their (service, client) order per label.
    return sorted(grants, key=lambda g: (order.get(g.risk, 1), g.service_label.lower()))


def fill_section(section: Section, path: str, database: str, home: str,
                 signer: Callable, app_dirs: Optional[List[str]],
                 allowed_only: bool, reader: Callable) -> Section:
    """Read one database into `section`; a read failure becomes `skipped`."""
    try:
        rows = reader(path)
    except TCCDBError as e:
        section.skipped = str(e)
        return section
    if allowed_only:
        rows = [r for r in rows if services.is_allowed(r["auth_value"])]
    if app_dirs is None:
        app_dirs = clients.default_app_dirs(home)
    section.grants = rows_to_grants(rows, database, signer, clients.build_index(app_dirs))
    return section


def user_section(home: str, signer: Callable = check_signature,
                 app_dirs: Optional[List[str]] = None,
                 allowed_only: bool = False,
                 reader: Callable = read_access) -> Section:
    section = Section(key="user", title="Your privacy grants (user database)",
                      explanation=USER_EXPLANATION, grants=[])
    return fill_section(section, os.path.join(home, USER_DB), "user", home,
                        signer, app_dirs, allowed_only, reader)

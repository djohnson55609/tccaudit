"""Lesson 1: grants in the user's own TCC database."""

import os
import re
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

FLAG_TERMINAL = "a terminal holds this: every command run in it inherits the grant"
FLAG_INTERPRETER = "a script interpreter holds this: every script it runs inherits the grant"
FLAG_REMOTE_LOGIN = "remote login (SSH) sessions inherit this grant"

NOT_FOUND = "not found"

# Lesson 2: TCC gives a grant to the *responsible* app, and whatever it starts
# inherits it. These clients start arbitrary code by design.
TERMINALS = frozenset([
    "com.apple.Terminal", "com.googlecode.iterm2", "dev.warp.Warp-Stable",
    "com.mitchellh.ghostty", "net.kovidgoyal.kitty", "org.alacritty",
    "com.github.wez.wezterm", "co.zeit.hyper", "org.tabby",
    "com.microsoft.VSCode",  # its built-in terminal inherits VS Code's grants
])
# Interpreters as program files (path clients). Versioned names count too:
# python3.11, python3.13t (free-threaded), perl5.30, ruby3.3, lua5.4.
INTERPRETERS = re.compile(
    r"(sh|bash|zsh|dash|ksh|csh|tcsh|fish|pwsh|osascript|node|java|php|tclsh"
    r"|pythonw?(\d+(\.\d+)?t?)?|perl(\d+(\.\d+)*)?|ruby(\d+(\.\d+)*)?"
    r"|lua(\d+(\.\d+)?)?)")
# Interpreters as app bundles: framework Pythons run inside Python.app, so TCC
# records the grant under its bundle ID. com.apple.python3 is Apple's Command
# Line Tools Python (confirmed on this Mac); org.python.python is python.org's
# and Homebrew's.
INTERPRETER_BUNDLES = frozenset(["com.apple.python3", "org.python.python"])
# What macOS grants FDA to when Sharing > Remote Login has
# "Allow full disk access for remote users" switched on.
REMOTE_LOGIN = "/usr/libexec/sshd-keygen-wrapper"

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


def _bundle_of(path: str) -> str:
    """The bundle ID of the .app a path is in (or is), or ""."""
    parts = path.rstrip("/").split("/")
    for i, part in enumerate(parts):
        if part.endswith(".app"):
            return clients.bundle_id("/".join(parts[:i + 1]))
    return ""


def inheritance_flags(client: str, client_type) -> List[str]:
    if client_type == 0:
        bundle = client
    elif client_type == 1:
        if client == REMOTE_LOGIN:
            return [FLAG_REMOTE_LOGIN]
        if INTERPRETERS.fullmatch(os.path.basename(client)):
            return [FLAG_INTERPRETER]
        # A self-built or unsigned terminal is stored by path, not bundle ID.
        bundle = _bundle_of(client)
    else:
        return []
    if bundle in TERMINALS:
        return [FLAG_TERMINAL]
    if bundle in INTERPRETER_BUNDLES:
        return [FLAG_INTERPRETER]
    return []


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
            if g.risk == "high":
                g.flags.extend(inheritance_flags(client, row["client_type"]))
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

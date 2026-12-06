"""Lesson 1: grants in the user's own TCC database."""

import os
import re
from datetime import datetime
from typing import Callable, Dict, List, Optional, Tuple

import clients
import csreq
import electron
import services
from finding import Grant, Section
from signing import (ADHOC, DEVELOPER, HIDDEN_TEXT, MISSING, UNSIGNED, CodeTraits,
                     check_signature, code_traits, run_command)
from tccdb import USER_DB, TCCDBError, read_access, redirect_notes

FLAG_ADHOC = "ad-hoc signed client"
FLAG_UNSIGNED = "unsigned client"
FLAG_TEMP_DIR = "client in temporary or shared folder"
FLAG_HIDDEN_DIR = "client in hidden folder"

FLAG_TERMINAL = "a terminal holds this: every command run in it inherits the grant"
FLAG_INTERPRETER = "a script interpreter holds this: every script it runs inherits the grant"
FLAG_REMOTE_LOGIN = "remote login (SSH) sessions inherit this grant"

FLAG_REQ_MISMATCH = ("the app on disk doesn't satisfy this grant's code requirement: "
                     "replaced, re-signed, or a different app using the same bundle ID")
FLAG_ORPHAN = ("no app with this bundle ID found (searched the Applications folders, "
               "app helpers, system extensions and Spotlight): probably left behind "
               "by a deleted app")
FLAG_ORPHAN_PATH = "the program this grant names no longer exists: a grant left behind"
FLAG_BROKEN = "the app's signature is broken: it was modified after it was signed"
FLAG_TARGET_MISMATCH = ("the app being controlled doesn't satisfy the requirement "
                        "stored for it: replaced, re-signed, or a different app "
                        "using the same bundle ID")
FLAG_TARGET_BROKEN = ("the app being controlled has a broken signature: it was "
                      "modified after it was signed")

# Lesson 4: what controlling each target reaches (from their scripting
# dictionaries on this Mac: Terminal "do script"; System Events "login item",
# "process", "keystroke"; Finder "duplicate", "move", "delete"; Shortcuts "run").
FLAG_AUTOMATES_TERMINAL = ("can type commands into a terminal: they run with the "
                           "terminal's grants (e.g. Full Disk Access)")
FLAG_AUTOMATES_SYSTEM_EVENTS = ("controls System Events: login items, processes, and "
                                "(if it also has Accessibility) keystrokes and clicks "
                                "in any app")
FLAG_AUTOMATES_FINDER = "controls the Finder: can open, copy, move and delete your files"
FLAG_AUTOMATES_SHORTCUTS = ("controls Shortcuts: can run any of your shortcuts, "
                            "including ones that run shell scripts")

# Lesson 5: an app that lets other code in passes its grants to that code.
# Hints about preconditions, not proof that anyone used them.
# Started from a terminal, the terminal is responsible (Lesson 5 lab), so
# launch-time tricks reach the app's own grant only when it's started on its
# own: by launchd (a LaunchAgent) or by open.
FLAG_NO_RUNTIME = ("no hardened runtime: code injected with DYLD_INSERT_LIBRARIES "
                   "when it's started by launchd or open gets this grant")
FLAG_DYLD_ENV = ("allows DYLD_ environment variables (entitlement): code injected "
                 "when it's started by launchd or open gets this grant")
FLAG_NO_LIB_VALIDATION = ("loads libraries and plugins signed by anyone "
                          "(disable-library-validation): a planted plugin gets this grant")
FLAG_DEBUGGABLE = ("can be debugged (get-task-allow): another process can attach "
                   "and act with this grant")
FLAG_ELECTRON_NODE = ("Electron app that can run as a Node.js interpreter (RunAsNode "
                      "fuse on): a script it runs when started by launchd or open "
                      "gets this grant")
FLAG_ELECTRON_INSPECT = ("Electron app that accepts --inspect (NodeCliInspect fuse on): "
                         "started that way by launchd or open, a debugger connecting "
                         "to it can run code with this grant")
FLAG_ELECTRON_UNKNOWN = ("Electron app whose fuses couldn't be read: check that "
                         "RunAsNode and NodeCliInspect are off")

FLAG_HIDDEN_TEXT = ("the app's path or program name contains a newline or other "
                    "invisible character: a way to fool tools that read codesign's "
                    "output (not checked further)")
# dyld ignores DYLD_ variables for restricted code, and library validation
# refuses an injected library from another developer.
CS_RESTRICT = 0x800
CS_REQUIRE_LV = 0x2000

RISKY_ENTITLEMENTS = {
    "com.apple.security.cs.allow-dyld-environment-variables": FLAG_DYLD_ENV,
    "com.apple.security.cs.disable-library-validation": FLAG_NO_LIB_VALIDATION,
    "com.apple.security.get-task-allow": FLAG_DEBUGGABLE,
}
# Shown (not flagged) alongside the risky ones: JIT is normal for Electron
# and browsers, but it's part of the picture.
SHOWN_ENTITLEMENTS = set(RISKY_ENTITLEMENTS) | {"com.apple.security.cs.allow-jit"}
# Code these checks apply to: Apple's own is protected by the system anyway.
CHECKED_SIGNATURES = (DEVELOPER, ADHOC, UNSIGNED)

AUTOMATION = "kTCCServiceAppleEvents"


def target_flags(target: str) -> List[str]:
    if target in services.TERMINALS:
        return [FLAG_AUTOMATES_TERMINAL]
    if target == services.SYSTEM_EVENTS:
        return [FLAG_AUTOMATES_SYSTEM_EVENTS]
    if target == services.FINDER:
        return [FLAG_AUTOMATES_FINDER]
    if target in services.SHORTCUTS:
        return [FLAG_AUTOMATES_SHORTCUTS]
    return []

NOT_FOUND = "not found"
APPLE_COMPONENT = "apple (system component)"

# Lesson 2: TCC gives a grant to the *responsible* app, and whatever it starts
# inherits it. These clients start arbitrary code by design.
TERMINALS = services.TERMINALS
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


def _outer_app(path: str) -> str:
    """The outermost .app a path is in (or is), or ""."""
    parts = path.rstrip("/").split("/")
    for i, part in enumerate(parts):
        if part.endswith(".app"):
            return "/".join(parts[:i + 1])
    return ""


def _electron_info(app: str) -> Tuple[bool, Optional[electron.Fuses]]:
    if not electron.is_electron(app):
        return False, None
    return True, electron.read_fuses(app)


def borrow_flags(traits: CodeTraits, is_electron: bool,
                 fuses: Optional[electron.Fuses]) -> List[str]:
    """Lesson 5: ways other code could run with this client's grants."""
    flags = []
    blocked = traits.code_flags is not None and traits.code_flags & (CS_RESTRICT | CS_REQUIRE_LV)
    if traits.runtime is False and not blocked:
        flags.append(FLAG_NO_RUNTIME)
    for ent, flag in RISKY_ENTITLEMENTS.items():
        if traits.entitlements and ent in traits.entitlements:
            flags.append(flag)
    if is_electron:
        node = fuses.run_as_node if fuses else None
        inspect = fuses.node_cli_inspect if fuses else None
        if node:
            flags.append(FLAG_ELECTRON_NODE)
        if inspect:
            flags.append(FLAG_ELECTRON_INSPECT)
        if not node and not inspect and (node is None or inspect is None):
            flags.append(FLAG_ELECTRON_UNKNOWN)
    return flags


def rows_to_grants(rows: List[dict], database: str, signer: Callable,
                   index: Dict[str, str], runner: Callable = run_command,
                   nested_dirs=(clients.SYSTEM_EXTENSIONS,),
                   traits: Optional[Callable] = None,
                   electron_info: Callable = _electron_info) -> List[Grant]:
    if traits is None:
        def traits(path: str) -> CodeTraits:
            return code_traits(path, runner)
    traits_cache: Dict[str, CodeTraits] = {}
    electron_cache: Dict[str, Tuple[bool, Optional[electron.Fuses]]] = {}
    signatures: Dict[str, Tuple[str, str]] = {}
    decoded: Dict[bytes, str] = {}
    checks: Dict[Tuple[str, str], str] = {}
    spotlight: Dict[str, List[str]] = {}
    nested: List[Dict[str, str]] = []      # built only if needed: it walks apps

    def sign(path: str) -> Tuple[str, str]:
        # Many grants share one app; codesign is slow, so ask once.
        if path not in signatures:
            signatures[path] = signer(path)
        return signatures[path]

    def verify(path: str, requirement: str) -> str:
        if (path, requirement) not in checks:
            checks[(path, requirement)] = csreq.check(path, requirement, runner)
        return checks[(path, requirement)]

    def spotlight_for(bundle: str) -> List[str]:
        if bundle not in spotlight:
            spotlight[bundle] = clients.candidates(bundle, runner)
        return spotlight[bundle]

    def nested_for(bundle: str) -> str:
        if not nested:
            nested.append(clients.build_nested_index(sorted(set(index.values())),
                                                     nested_dirs))
        return nested[0].get(bundle, "")

    def requirement_of(blob) -> str:
        key = bytes(blob) if isinstance(blob, (bytes, bytearray, memoryview)) else b""
        if key not in decoded:
            decoded[key] = csreq.decode(key, runner)
        return decoded[key]

    def better_copy(bundle: str, path: str, requirement: str) -> str:
        """Two apps can share a bundle ID: another copy that matches, or ""."""
        for alt in [nested_for(bundle)] + spotlight_for(bundle):
            if alt and alt != path and verify(alt, requirement) == csreq.MATCHES:
                return alt
        return ""

    def check_target(g: Grant, row: dict) -> None:
        """Lesson 4: find the controlled app and check it like a client."""
        if row.get("indirect_object_identifier_type") != 0:
            g.target_check = csreq.UNKNOWN     # not a bundle ID: can't look it up
            return
        g.target_requirement = requirement_of(row.get("indirect_object_code_identity"))
        g.target_path = index.get(g.target, "")
        if not g.target_path and g.target_requirement and \
                not csreq.is_apple(g.target_requirement):
            g.target_path = nested_for(g.target)
            if not g.target_path:
                found = spotlight_for(g.target)
                g.target_path = found[0] if found else ""
        if not g.target_path:
            g.target_check = (csreq.APP_NOT_FOUND if g.target_requirement
                              else csreq.NO_REQUIREMENT)
            return
        g.target_check = verify(g.target_path, g.target_requirement)
        if g.target_check == csreq.MISMATCH:
            alt = better_copy(g.target, g.target_path, g.target_requirement)
            if alt:
                g.target_path, g.target_check = alt, csreq.MATCHES

    def check_borrowable(g: Grant) -> None:
        """Lesson 5: can other code get in and use this grant?"""
        path = g.client_path
        if path not in traits_cache:
            traits_cache[path] = traits(path)
        t = traits_cache[path]
        app = _outer_app(path)
        if app and app not in electron_cache:
            electron_cache[app] = electron_info(app)
        is_electron, fuses = electron_cache[app] if app else (False, None)

        g.runtime = t.runtime
        # Short names: "com.apple.security.cs.allow-jit" -> "allow-jit".
        g.entitlements = sorted(e.rsplit(".", 1)[-1] for e in (t.entitlements or ())
                                if e in SHOWN_ENTITLEMENTS)
        if is_electron:
            g.electron = {"run_as_node": fuses.run_as_node if fuses else None,
                          "node_options": fuses.node_options if fuses else None,
                          "node_cli_inspect": fuses.node_cli_inspect if fuses else None}
        g.flags.extend(borrow_flags(t, is_electron, fuses))

    grants = []
    for row in rows:
        service = str(row["service"])
        client = str(row["client"])
        client_type = row["client_type"]
        target = row.get("indirect_object_identifier")
        g = Grant(
            database=database,
            service=service,
            service_label=services.label(service),
            risk=services.risk(service),
            client=client,
            client_type=clients.type_name(client_type),
            target="" if target in (None, "UNUSED") else str(target),
            allowed=services.describe_value(row["auth_value"]),
            reason=services.describe_reason(row["auth_reason"]),
            last_modified=_date(row.get("last_modified")),
            client_path=clients.resolve(client, client_type, index),
        )

        # Lesson 3: the stored requirement says which code the grant is for.
        g.requirement = requirement_of(row.get("csreq"))
        apple = csreq.is_apple(g.requirement)

        if not g.client_path and client_type == 0 and g.requirement and not apple:
            # Not a top-level app in the usual folders: look inside apps
            # (helpers, login items), in system extensions, then Spotlight.
            g.client_path = nested_for(client)
            if not g.client_path:
                found = spotlight_for(client)
                g.client_path = found[0] if found else ""

        if g.client_path:
            g.signature, g.signer = sign(g.client_path)
            if g.signature == MISSING:
                g.requirement_check = csreq.APP_NOT_FOUND
            else:
                g.requirement_check = verify(g.client_path, g.requirement)
            if g.requirement_check == csreq.MISMATCH and client_type == 0:
                # Try the other copies before blaming the first one we found.
                alt = better_copy(client, g.client_path, g.requirement)
                if alt:
                    g.client_path = alt
                    g.signature, g.signer = sign(alt)
                    g.requirement_check = csreq.MATCHES
        elif apple:
            # Apple's own daemons and services have no app folder.
            g.signature = APPLE_COMPONENT
            g.requirement_check = csreq.APP_NOT_FOUND
        else:
            g.signature = NOT_FOUND
            g.requirement_check = (csreq.APP_NOT_FOUND if g.requirement
                                   else csreq.NO_REQUIREMENT)

        automation = (service == AUTOMATION and bool(g.target)
                      and row.get("indirect_object_identifier_type") == 0)
        if service == AUTOMATION and g.target:
            check_target(g, row)
        if automation:
            # Rated by what it controls. An unknown target stays high.
            g.risk = services.automation_risk(g.target)

        # A denial is good news: never flag it.
        if services.is_allowed(row["auth_value"]):
            if g.signature == HIDDEN_TEXT:
                g.flags.append(FLAG_HIDDEN_TEXT)
            if g.signature == ADHOC:
                g.flags.append(FLAG_ADHOC)
            elif g.signature == UNSIGNED:
                g.flags.append(FLAG_UNSIGNED)
            if g.requirement_check == csreq.MISMATCH:
                g.flags.append(FLAG_REQ_MISMATCH)
            elif g.requirement_check == csreq.BROKEN:
                g.flags.append(FLAG_BROKEN)
            if g.target_check == csreq.MISMATCH:
                g.flags.append(FLAG_TARGET_MISMATCH)
            elif g.target_check == csreq.BROKEN:
                g.flags.append(FLAG_TARGET_BROKEN)
            if automation:
                g.flags.extend(target_flags(g.target))
            # Orphan only when we can judge: a bundle ID with a non-Apple
            # requirement and no bundle anywhere, or a path client whose file
            # is gone. A bundle ID with no requirement could be anything.
            if client_type == 0 and g.signature == NOT_FOUND and g.requirement:
                g.flags.append(FLAG_ORPHAN)
            elif client_type == 1 and g.signature == MISSING:
                g.flags.append(FLAG_ORPHAN_PATH)
            if client_type == 1:
                g.flags.extend(path_flags(client))
            if g.risk == "high":
                g.flags.extend(inheritance_flags(client, client_type))
                if g.client_path and g.signature in CHECKED_SIGNATURES:
                    check_borrowable(g)
        grants.append(g)

    order = {tier: i for i, tier in enumerate(services.TIERS)}
    # sorted() is stable, so rows keep their (service, client) order per label.
    return sorted(grants, key=lambda g: (order.get(g.risk, 1), g.service_label.lower()))


def fill_section(section: Section, path: str, database: str, home: str,
                 signer: Callable, app_dirs: Optional[List[str]],
                 allowed_only: bool, reader: Callable,
                 runner: Callable = run_command,
                 nested_dirs=(clients.SYSTEM_EXTENSIONS,)) -> Section:
    """Read one database into `section`; a read failure becomes `skipped`."""
    section.notes = redirect_notes(path)
    try:
        rows = reader(path)
    except TCCDBError as e:
        section.skipped = str(e)
        return section
    if allowed_only:
        rows = [r for r in rows if services.is_allowed(r["auth_value"])]
    if app_dirs is None:
        app_dirs = clients.default_app_dirs(home)
    section.grants = rows_to_grants(rows, database, signer, clients.build_index(app_dirs),
                                    runner=runner, nested_dirs=nested_dirs)
    return section


def user_section(home: str, signer: Callable = check_signature,
                 app_dirs: Optional[List[str]] = None,
                 allowed_only: bool = False,
                 reader: Callable = read_access,
                 runner: Callable = run_command,
                 nested_dirs=(clients.SYSTEM_EXTENSIONS,)) -> Section:
    section = Section(key="user", title="Your privacy grants (user database)",
                      explanation=USER_EXPLANATION, grants=[])
    return fill_section(section, os.path.join(home, USER_DB), "user", home,
                        signer, app_dirs, allowed_only, reader, runner, nested_dirs)

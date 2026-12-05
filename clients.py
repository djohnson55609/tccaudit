"""Find the app or program on disk that a TCC grant belongs to."""

import os
import plistlib
import re
import subprocess
from typing import Callable, Dict, List

TYPE_NAMES = {0: "bundle id", 1: "path"}


def type_name(client_type) -> str:
    return TYPE_NAMES.get(client_type, "type {}".format(client_type))


def default_app_dirs(home: str) -> List[str]:
    return ["/Applications", "/Applications/Utilities",
            "/System/Applications", "/System/Applications/Utilities",
            # Finder and System Events, common Automation targets (Lesson 4)
            "/System/Library/CoreServices",
            os.path.join(home, "Applications")]


def bundle_id(app: str) -> str:
    info_path = os.path.join(app, "Contents", "Info.plist")
    # Regular files only: ~/Applications is user-writable, and opening a
    # named pipe placed here would block forever.
    if not os.path.isfile(info_path):
        return ""
    try:
        with open(info_path, "rb") as f:
            info = plistlib.load(f)
    except Exception:
        # Info.plist is app-supplied: anything malformed just means "unknown".
        return ""
    value = info.get("CFBundleIdentifier") if isinstance(info, dict) else None
    return value if isinstance(value, str) else ""


def build_index(app_dirs: List[str]) -> Dict[str, str]:
    """Map bundle ID -> app path for every .app directly inside app_dirs.

    Read once per run, so each grant is a dictionary lookup. Earlier folders
    win when two apps claim the same bundle ID.
    """
    index: Dict[str, str] = {}
    for folder in app_dirs:
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        for name in names:
            path = os.path.join(folder, name)
            if not name.endswith(".app") or not os.path.isdir(path):
                continue
            bundle = bundle_id(path)
            if bundle and bundle not in index:
                index[bundle] = path
    return index


def resolve(client: str, client_type, index: Dict[str, str]) -> str:
    """Where the client lives on disk, or "" if we can't tell.

    Trusts the first app claiming the bundle ID. Any app can claim any ID,
    so this is a best guess until Lesson 3 checks the grant's stored code
    requirement against the app's signature.
    """
    if client_type == 1:
        return client
    if client_type == 0:
        return index.get(client, "")
    return ""


# Bundle IDs are reverse-DNS: letters, digits, dots, hyphens, underscores.
# Anything else never reaches mdfind's query language.
_SAFE_ID = re.compile(r"[A-Za-z0-9._-]+")

# Kinds of bundle that can hold a TCC grant.
BUNDLE_SUFFIXES = (".app", ".appex", ".xpc", ".systemextension")
SYSTEM_EXTENSIONS = "/Library/SystemExtensions"
# Folders inside an app that hold helpers; Resources and MacOS never do.
_SKIP = {"Resources", "MacOS", "_CodeSignature", "Headers", "Modules"}
_MAX_DEPTH = 8


def build_nested_index(apps, extra_dirs) -> Dict[str, str]:
    """Bundle ID -> path for bundles nested inside `apps` (helpers, login
    items, extensions) and inside `extra_dirs` (e.g. system extensions).

    Grants are often held by these, and Spotlight doesn't index inside app
    bundles. Symlinked folders aren't followed.
    """
    index: Dict[str, str] = {}
    roots = [os.path.join(a, "Contents") for a in apps] + list(extra_dirs)
    for root in roots:
        base = root.count(os.sep)
        for folder, dirs, _ in os.walk(root):
            depth = folder.count(os.sep) - base
            keep = []
            for d in sorted(dirs):
                path = os.path.join(folder, d)
                if d.endswith(BUNDLE_SUFFIXES):
                    found = bundle_id(path)
                    if found and found not in index:
                        index[found] = path
                    keep.append(d)        # bundles can nest further
                elif d not in _SKIP and depth < _MAX_DEPTH:
                    keep.append(d)
            dirs[:] = keep
    return index


def candidates(bundle: str, runner: Callable) -> List[str]:
    """Every bundle Spotlight knows with this bundle ID (Trash excluded)."""
    if not _SAFE_ID.fullmatch(bundle):
        return []
    try:
        code, output = runner(["mdfind", "kMDItemCFBundleIdentifier == '{}'".format(bundle)])
    except (OSError, subprocess.TimeoutExpired):
        return []
    if code != 0:
        return []
    return [line for line in output.splitlines()
            if line.endswith(BUNDLE_SUFFIXES) and "/.Trash/" not in line
            and os.path.isdir(line)]


def find_elsewhere(bundle: str, runner: Callable) -> str:
    """Ask Spotlight for this bundle ID outside the usual folders; "" if none."""
    found = candidates(bundle, runner)
    return found[0] if found else ""

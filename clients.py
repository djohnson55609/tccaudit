"""Find the app or program on disk that a TCC grant belongs to."""

import os
import plistlib
from typing import Dict, List

TYPE_NAMES = {0: "bundle id", 1: "path"}


def type_name(client_type) -> str:
    return TYPE_NAMES.get(client_type, "type {}".format(client_type))


def default_app_dirs(home: str) -> List[str]:
    return ["/Applications", "/Applications/Utilities",
            "/System/Applications", "/System/Applications/Utilities",
            os.path.join(home, "Applications")]


def _bundle_id(app: str) -> str:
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
            bundle_id = _bundle_id(path)
            if bundle_id and bundle_id not in index:
                index[bundle_id] = path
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

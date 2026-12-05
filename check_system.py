"""Lesson 2: machine-wide grants in the system TCC database."""

import os
from typing import Callable, List, Optional

import clients
from check_user import fill_section
from finding import Section
from signing import check_signature, run_command
from tccdb import SYSTEM_DB, read_access

SYSTEM_EXPLANATION = (
    "Grants that reach beyond one user's data, stored in "
    "/Library/Application Support/com.apple.TCC/TCC.db: Full Disk Access, "
    "Accessibility (control the computer), Screen Recording, Input Monitoring "
    "(read keystrokes), Developer Tools and Endpoint Security. These are what "
    "attackers most want. Windows: privileges such as SeBackupPrivilege, and "
    "keyboard hooks and screen capture, which need no permission there. "
    "Linux: capabilities, the input group, and X11 (open to every client)."
)


def system_section(signer: Callable = check_signature,
                   app_dirs: Optional[List[str]] = None,
                   allowed_only: bool = False,
                   reader: Callable = read_access,
                   path: str = SYSTEM_DB,
                   home: Optional[str] = None,
                   runner: Callable = run_command,
                   nested_dirs=(clients.SYSTEM_EXTENSIONS,)) -> Section:
    section = Section(key="system", title="Machine-wide grants (system database)",
                      explanation=SYSTEM_EXPLANATION, grants=[])
    return fill_section(section, path, "system", home or os.path.expanduser("~"),
                        signer, app_dirs, allowed_only, reader, runner, nested_dirs)

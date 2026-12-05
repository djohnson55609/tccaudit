"""Classify who signed a program or app bundle, using macOS's `codesign` tool.

Copied from pershunt and extended for .app bundles.
"""

import os
import subprocess
from typing import Callable, List, Optional, Tuple

APPLE = "apple"              # Apple's own code ("Software Signing")
DEVELOPER = "developer"      # signed with a real identity, e.g. a Developer ID
ADHOC = "adhoc"              # signed with no identity: integrity, not authorship
UNSIGNED = "unsigned"        # no signature at all
MISSING = "missing"          # the program file doesn't exist
SCRIPT = "not-a-binary"      # a script (#!); scripts aren't code-signed
UNKNOWN = "unknown"          # codesign failed or said something unexpected

# A runner takes argv and returns (exit code, stdout + stderr).
Runner = Callable[[List[str]], Tuple[int, str]]


def run_command(args: List[str]) -> Tuple[int, str]:
    # errors="replace": a hostile file name can put invalid UTF-8 in the
    # output; show it as � rather than crash the scan.
    result = subprocess.run(args, capture_output=True, text=True,
                            errors="replace", timeout=10)
    return result.returncode, result.stdout + result.stderr


def _is_script(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"#!"
    except OSError:
        return False  # can't read it; let codesign have a go


def check_signature(path: Optional[str], runner: Runner = run_command) -> Tuple[str, str]:
    """Return (category, signer) for the program at `path`."""
    if path is None:
        return MISSING, ""
    if not os.path.isabs(path):
        # A bare name like "python3" would be looked up relative to wherever
        # tccaudit happens to run, which says nothing about the real client.
        return UNKNOWN, ""
    if os.path.isdir(path):
        # An app bundle is a folder, and codesign checks the whole bundle.
        # Any other folder isn't something TCC grants to.
        if not path.rstrip("/").endswith(".app"):
            return UNKNOWN, ""
    elif not os.path.isfile(path):
        return MISSING, ""
    elif _is_script(path):
        return SCRIPT, ""
    try:
        _, output = runner(["codesign", "-dv", "--verbose=2", path])
    except (OSError, subprocess.TimeoutExpired):
        return UNKNOWN, ""

    if "not signed at all" in output:
        return UNSIGNED, ""
    if "Signature=adhoc" in output:
        return ADHOC, ""
    for line in output.splitlines():
        if line.startswith("Authority="):
            # The first Authority line is the signer; the rest is the
            # chain up to Apple's root certificate.
            signer = line[len("Authority="):]
            if signer == "Software Signing":
                return APPLE, signer
            return DEVELOPER, signer
    return UNKNOWN, ""

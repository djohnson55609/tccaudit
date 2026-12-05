"""Lesson 3: decode a grant's stored code requirement and check an app against it.

A requirement is a compiled rule about a code signature ("signed by Apple
with identifier X", "signed by team ABC", "exactly this binary"). TCC stores
one with each grant and checks the running app against it.
"""

import re
import subprocess

from signing import Runner, run_command

MAGIC = b"\xfa\xde\x0c\x00"      # every compiled requirement starts with this

MATCHES = "matches"
MISMATCH = "does not match"
NO_REQUIREMENT = "no requirement stored"
APP_NOT_FOUND = "app not found"
UNKNOWN = "unknown"

# "anchor apple" alone means Apple's own signature; "anchor apple generic"
# means any certificate Apple issued to a developer. Quoted strings are
# removed first so an identifier can't fake it.
_STRINGS = re.compile(r'"(?:[^"\\]|\\.)*"')
_APPLE = re.compile(r"\banchor apple\b(?!\s+generic)")


def decode(blob, runner: Runner = run_command) -> str:
    """The requirement as text, or "" if there's none or it can't be read."""
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        return ""
    blob = bytes(blob)
    if not blob.startswith(MAGIC):
        return ""
    try:
        code, output = runner(["csreq", "-r", "-", "-t"], input_bytes=blob)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return output.strip() if code == 0 else ""


def check(path: str, requirement: str, runner: Runner = run_command) -> str:
    """Does the code at `path` satisfy `requirement`?"""
    if not requirement:
        return NO_REQUIREMENT
    try:
        # One argv element, no shell: the text comes from the database.
        code, _ = runner(["codesign", "--verify", "-R=" + requirement, path])
    except (OSError, subprocess.TimeoutExpired):
        return UNKNOWN
    if code == 0:
        return MATCHES
    if code == 3:            # "code failed to satisfy specified code requirement(s)"
        return MISMATCH
    return UNKNOWN           # e.g. the signature itself is broken


def is_apple(requirement: str) -> bool:
    return bool(_APPLE.search(_STRINGS.sub('""', requirement)))

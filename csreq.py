"""Lesson 3: decode a grant's stored code requirement and check an app against it.

A requirement is a compiled rule about a code signature ("signed by Apple
with identifier X", "signed by team ABC", "exactly this binary"). TCC stores
one with each grant and checks the running app against it.
"""

import os
import re
import subprocess

from signing import Runner, run_command

MAGIC = b"\xfa\xde\x0c\x00"      # every compiled requirement starts with this

MATCHES = "matches"
MISMATCH = "does not match"
NO_REQUIREMENT = "no requirement stored"
APP_NOT_FOUND = "app not found"
BROKEN = "signature broken"
UNKNOWN = "unknown"

# "anchor apple" alone means Apple's own signature; "anchor apple generic"
# means any certificate Apple issued to a developer. Quoted strings are
# removed first so an identifier can't fake it.
_STRINGS = re.compile(r'"(?:[^"\\]|\\.)*"')
_APPLE = re.compile(r"\banchor apple\b(?!\s+generic)")
# codesign's words when the code changed after it was signed (exit code 1).
_BROKEN = ("failed strict validation", "sealed resource", "invalid signature")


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
    if not os.path.isabs(path):
        # A relative path would be read against wherever tccaudit runs (and
        # "-x" would be an option): it says nothing about the real client.
        return UNKNOWN
    try:
        # One argv element, no shell: the text comes from the database.
        code, output = runner(["codesign", "--verify", "-R=" + requirement, path])
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return UNKNOWN       # ValueError: a NUL byte in the path
    if code == 0:
        return MATCHES
    if code == 3:            # "code failed to satisfy specified code requirement(s)"
        return MISMATCH
    if code == 1 and any(word in output for word in _BROKEN):
        return BROKEN        # modified after signing: confirmed exit 1 on this Mac
    return UNKNOWN


def is_apple(requirement: str) -> bool:
    return bool(_APPLE.search(_STRINGS.sub('""', requirement)))

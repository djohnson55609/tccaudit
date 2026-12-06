"""Classify who signed a program or app bundle, using macOS's `codesign` tool.

Copied from pershunt and extended for .app bundles.
"""

import os
import plistlib
import re
import subprocess
from dataclasses import dataclass
from typing import Callable, FrozenSet, List, Optional, Tuple
from xml.parsers.expat import ExpatError

APPLE = "apple"              # Apple's own code ("Software Signing")
DEVELOPER = "developer"      # signed with a real identity, e.g. a Developer ID
ADHOC = "adhoc"              # signed with no identity: integrity, not authorship
UNSIGNED = "unsigned"        # no signature at all
MISSING = "missing"          # the program file doesn't exist
SCRIPT = "not-a-binary"      # a script (#!); scripts aren't code-signed
UNKNOWN = "unknown"          # codesign failed or said something unexpected
HIDDEN_TEXT = "name has control characters"  # see has_hidden_text

# A runner takes argv (and optional stdin bytes) and returns
# (exit code, stdout + stderr).
Runner = Callable[..., Tuple[int, str]]


def run_command(args: List[str], input_bytes: Optional[bytes] = None) -> Tuple[int, str]:
    # No input means an empty stdin, never the keyboard: a tool waiting to
    # read would hang the scan.
    if input_bytes is None:
        result = subprocess.run(args, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=10)
    else:
        result = subprocess.run(args, input=input_bytes,
                                capture_output=True, timeout=10)
    # errors="replace": a hostile file name can put invalid UTF-8 in the
    # output; show it as \ufffd rather than crash the scan.
    return result.returncode, (result.stdout + result.stderr).decode("utf-8", "replace")


def _is_script(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"#!"
    except OSError:
        return False  # can't read it; let codesign have a go


def _hidden(text: str) -> bool:
    return not text.isprintable()


def has_hidden_text(path: str) -> bool:
    """Does the path, or a bundle's program name, contain a newline or
    other invisible character?

    codesign starts its output with "Executable=<path>", so a newline there
    lets whoever named the folder or program add their own lines, such as
    "Authority=Software Signing" (Lesson 5 review). Nothing is parsed for
    such a path. Reads only names and Info.plist.
    """
    if _hidden(path):
        return True
    if not path.rstrip("/").endswith(".app"):
        return False
    names = []
    macos = os.path.join(path, "Contents", "MacOS")
    try:
        names.extend(os.listdir(macos))
    except OSError:
        pass
    try:
        with open(os.path.join(path, "Contents", "Info.plist"), "rb") as f:
            info = plistlib.load(f)
        executable = info.get("CFBundleExecutable") if isinstance(info, dict) else None
        if isinstance(executable, str):
            names.append(executable)
    except (OSError, plistlib.InvalidFileException, ExpatError, ValueError, TypeError):
        pass
    return any(_hidden(n) for n in names)


def _without_executable_line(output: str) -> str:
    # With has_hidden_text ruled out, the path is on this one line.
    return "\n".join(line for line in output.split("\n")
                     if not line.startswith("Executable="))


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
    if has_hidden_text(path):
        return HIDDEN_TEXT, ""
    try:
        _, output = runner(["codesign", "-dv", "--verbose=2", path])
    except (OSError, subprocess.TimeoutExpired):
        return UNKNOWN, ""
    output = _without_executable_line(output)

    if "not signed at all" in output:
        return UNSIGNED, ""
    if "Signature=adhoc" in output:
        return ADHOC, ""
    for line in output.split("\n"):
        if line.startswith("Authority="):
            # The first Authority line is the signer; the rest is the
            # chain up to Apple's root certificate.
            signer = line[len("Authority="):]
            if signer == "Software Signing":
                return APPLE, signer
            return DEVELOPER, signer
    return UNKNOWN, ""


# --- Lesson 5: what makes a program borrowable ---------------------------

RUNTIME_FLAG = 0x10000   # "flags=0x10000(runtime)": the hardened runtime

# Only the CodeDirectory line: "Executable Segment flags=" is something else.
_CODE_FLAGS = re.compile(r"^CodeDirectory\b.*\bflags=0x([0-9a-fA-F]+)\(", re.MULTILINE)


@dataclass(frozen=True)
class CodeTraits:
    """What a signature says about how open a program is to borrowed code.

    None always means "couldn't tell", which must never raise a flag.
    """

    runtime: Optional[bool] = None                  # hardened runtime on?
    entitlements: Optional[FrozenSet[str]] = None   # keys whose value is true
    code_flags: Optional[int] = None                # the whole flags=0x… value


def _code_flags(output: str) -> Optional[int]:
    match = _CODE_FLAGS.search(output)
    return int(match.group(1), 16) if match else None


def _entitlements(code: int, output: str) -> Optional[FrozenSet[str]]:
    if code != 0:
        return None
    output = _without_executable_line(output)
    start = output.find("<?xml")
    if start < 0:
        start = output.find("<plist")
    if start < 0:
        # Signed, but no entitlements at all: codesign prints only the
        # "Executable=" line.
        return frozenset()
    end = output.find("</plist>", start)
    if end < 0:
        return None
    try:
        # plistlib refuses entity declarations and fetches nothing.
        data = plistlib.loads(output[start:end + len("</plist>")].encode("utf-8"))
    except (plistlib.InvalidFileException, ExpatError, ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    return frozenset(k for k, v in data.items() if isinstance(k, str) and v is True)


def code_traits(path: Optional[str], runner: Runner = run_command) -> CodeTraits:
    """Read the hardened-runtime flag and entitlements of `path`.

    Runs `codesign` twice, read-only, with `path` as one argv element.
    """
    if path is None or not os.path.isabs(path) or not os.path.exists(path):
        return CodeTraits()
    if has_hidden_text(path):
        return CodeTraits()
    try:
        _, dv = runner(["codesign", "-dv", "--verbose=4", path])
        code, ents = runner(["codesign", "-d", "--entitlements", "-", "--xml", path])
    except (OSError, subprocess.TimeoutExpired):
        return CodeTraits()
    flags = _code_flags(_without_executable_line(dv))
    return CodeTraits(runtime=None if flags is None else bool(flags & RUNTIME_FLAG),
                      entitlements=_entitlements(code, ents), code_flags=flags)

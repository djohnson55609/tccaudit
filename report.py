"""Turn Sections of Grants into a readable report, or JSON."""

import json
import textwrap
from typing import List, Sequence

from finding import Grant, Section

WIDTH = 78


def _plural(n: int, word: str) -> str:
    return "{} {}{}".format(n, word, "" if n == 1 else "s")


def _clean(text: str) -> str:
    """Escape anything that isn't safely printable (copied from pershunt).

    Client names and paths can be chosen by whoever made the app. Without
    this, a newline could forge report lines, and a terminal escape code
    (ESC[8m) could hide the rest of the report, flags included.
    """
    return "".join(
        ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii")
        for ch in str(text)
    )


_FUSES = (("run_as_node", "RunAsNode"), ("node_options", "NodeOptions"),
          ("node_cli_inspect", "NodeCliInspect"))
_FUSE_WORDS = {True: "on", False: "off", None: "unknown"}

INHERITED_TITLE = "What runs with borrowed grants"
INHERITED_EXPLANATION = (
    "TCC checks the app responsible for a program, and a terminal is "
    "responsible for everything started in it. So every script, installer "
    "and tool you run there gets these, without being asked."
)


def _format_grant(g: Grant) -> List[str]:
    heading = "{}  ({}, {} risk)".format(g.service_label, g.service, g.risk)
    lines = ["  " + _clean(heading),
             "    client:    {} ({})".format(_clean(g.client), _clean(g.client_type))]
    if g.target and g.service == "kTCCServiceAppleEvents":
        where = " (" + g.target_path + ")" if g.target_path else ""
        lines.append("    target:    " + _clean(g.target + where))
    elif g.target:
        # Other services use the column for things that aren't apps.
        lines.append("    object:    " + _clean(g.target))
    lines.append("    status:    {}, {}".format(_clean(g.allowed), _clean(g.reason)))
    if g.last_modified:
        lines.append("    changed:   " + _clean(g.last_modified))
    if g.client_path:
        lines.append("    app:       " + _clean(g.client_path))
    if g.signature:
        signed = g.signature + (" (" + g.signer + ")" if g.signer else "")
        lines.append("    signature: " + _clean(signed))
    if g.requirement:
        lines.append("    requirement: " + _clean(g.requirement))
    if g.requirement_check:
        lines.append("    check:     " + _clean(g.requirement_check))
    if g.target_requirement:
        lines.append("    target requirement: " + _clean(g.target_requirement))
    if g.target_check:
        lines.append("    target check: " + _clean(g.target_check))
    if g.runtime is not None:
        lines.append("    runtime:   " + ("hardened" if g.runtime else "not hardened"))
    if g.entitlements:
        lines.append("    entitlements: " + _clean(", ".join(g.entitlements)))
    if g.electron:
        lines.append("    electron:  " + ", ".join(
            "{} {}".format(name, _FUSE_WORDS[g.electron.get(key)])
            for key, name in _FUSES))
    if g.error:
        lines.append("    error: " + _clean(g.error))
    lines.extend("    ! " + _clean(flag) for flag in g.flags)
    return lines


def format_text(sections: List[Section], brief: bool = False,
                inherited: Sequence[str] = ()) -> str:
    lines = []
    total = allowed = flagged = 0
    for s in sections:
        lines.append("== {} ==".format(s.title))
        if not brief:
            lines.extend(textwrap.wrap(s.explanation, WIDTH,
                                       initial_indent="  ", subsequent_indent="  "))
        lines.extend("  ! " + _clean(note) for note in s.notes)
        lines.append("")
        if s.skipped:
            lines.append("  skipped: " + _clean(s.skipped))
        elif not s.grants:
            lines.append("  No grants found.")
        for g in s.grants:
            lines.extend(_format_grant(g))
            lines.append("")
            total += 1
            allowed += 1 if g.allowed == "allowed" else 0
            flagged += 1 if g.flags else 0
        if s.skipped or not s.grants:
            lines.append("")
    if inherited and not brief:
        lines.append("== {} ==".format(INHERITED_TITLE))
        lines.extend(textwrap.wrap(INHERITED_EXPLANATION, WIDTH,
                                   initial_indent="  ", subsequent_indent="  "))
        lines.append("")
        for line in inherited:
            lines.extend(textwrap.wrap(_clean(line), WIDTH,
                                       initial_indent="  ", subsequent_indent="    "))
        lines.append("")
    lines.append("{} ({} allowed), {} flagged. Flags are hints, not verdicts.".format(
        _plural(total, "grant"), allowed, flagged))
    return "\n".join(lines) + "\n"


def to_json(sections: List[Section]) -> str:
    return json.dumps({"sections": [s.to_dict() for s in sections]}, indent=2)

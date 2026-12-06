"""Lesson 5: what every program started from a terminal or interpreter gets.

TCC checks the *responsible* process. Anything a terminal starts is the
terminal's responsibility, so it runs with all of the terminal's grants. This
turns the grants already read into one line per such client. It runs no
tools; for a path client it may read the Info.plist of the app it's in,
the same way the flags do.
"""

import os
from typing import Dict, List, Tuple

import check_user
import services
from finding import Grant, Section

AUTOMATION = "kTCCServiceAppleEvents"
_TYPE_NUMBER = {"bundle id": 0, "path": 1}


def _name(path: str, fallback: str) -> str:
    if not path:
        return fallback
    base = os.path.basename(path.rstrip("/"))
    return base[:-len(".app")] if base.endswith(".app") else base


def _kind(g: Grant) -> str:
    """"terminal", "interpreter" or "" for this grant's client."""
    flags = check_user.inheritance_flags(g.client, _TYPE_NUMBER.get(g.client_type))
    if check_user.FLAG_TERMINAL in flags:
        return "terminal"
    if check_user.FLAG_INTERPRETER in flags:
        return "interpreter"
    return ""


def summary(sections: List[Section]) -> List[str]:
    """One line per terminal or interpreter that holds allowed grants."""
    order = {tier: i for i, tier in enumerate(services.TIERS)}
    clients: Dict[Tuple[str, str], List[Grant]] = {}
    kinds: Dict[Tuple[str, str], str] = {}
    for s in sections:
        for g in s.grants:
            if g.allowed != "allowed":
                continue
            key = (g.client, g.client_type)
            if key not in kinds:
                kinds[key] = _kind(g)
            if kinds[key]:
                clients.setdefault(key, []).append(g)

    lines = []
    for key, grants in clients.items():
        grants = sorted(grants, key=lambda g: (order.get(g.risk, 1), g.service_label.lower()))
        items: List[str] = []
        targets: List[str] = []
        for g in grants:
            if g.service == AUTOMATION and g.target:
                if not targets:
                    items.append("")          # placeholder: filled in below
                name = _name(g.target_path, g.target)
                if name not in targets:
                    targets.append(name)
            elif g.service_label not in items:
                items.append(g.service_label)
        if targets:
            items[items.index("")] = "Automation of " + ", ".join(targets)

        first = grants[0]
        who = _name(first.client_path, first.client)
        if kinds[key] == "terminal":
            lead = "Anything you run in {} inherits: ".format(who)
        else:
            lead = "Anything {} runs inherits: ".format(who)
        lines.append(lead + "; ".join(items))
    return lines

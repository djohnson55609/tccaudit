#!/usr/bin/env python3
"""tccaudit: list and explain the privacy permissions granted on this Mac.

Read-only: it never changes a grant, and opens TCC databases read-only.
"""

import sys

# Don't write __pycache__ folders: under sudo they'd be owned by root and left
# in the project. This must run before our own modules are imported.
sys.dont_write_bytecode = True

import argparse  # noqa: E402
import os  # noqa: E402
import pwd  # noqa: E402
from typing import Callable, Dict, List, Mapping, Optional  # noqa: E402

from check_system import system_section  # noqa: E402
from clients import SYSTEM_EXTENSIONS  # noqa: E402
from check_user import user_section  # noqa: E402
from finding import Section  # noqa: E402
from inherit import summary  # noqa: E402
from report import _clean, format_text, to_json  # noqa: E402
import snapshot  # noqa: E402
from signing import check_signature, run_command  # noqa: E402
from tccdb import SYSTEM_DB  # noqa: E402

# Each check takes (home, signer, app_dirs, allowed_only, system_db, runner,
# nested_dirs) and returns Sections. Listed in report order.
CHECKS: Dict[str, Callable[..., List[Section]]] = {
    "user": lambda home, signer, app_dirs, allowed_only, system_db, runner, nested: [
        user_section(home, signer, app_dirs, allowed_only, runner=runner,
                     nested_dirs=nested)],
    "system": lambda home, signer, app_dirs, allowed_only, system_db, runner, nested: [
        system_section(signer, app_dirs, allowed_only, path=system_db, home=home,
                       runner=runner, nested_dirs=nested)],
}


def real_home(environ: Mapping[str, str] = os.environ,
              euid: Optional[int] = None,
              getpwnam: Callable = pwd.getpwnam) -> str:
    """The invoking user's home folder, even when run with sudo."""
    if euid is None:
        euid = os.geteuid()
    sudo_user = environ.get("SUDO_USER")
    if euid == 0 and sudo_user:
        try:
            return getpwnam(sudo_user).pw_dir
        except KeyError:
            pass  # SUDO_USER names no real user; fall back to root's home
    return os.path.expanduser("~")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tccaudit",
        description="List and explain macOS privacy (TCC) grants (read-only).")
    parser.add_argument("--brief", action="store_true",
                        help="hide the explanation under each section")
    parser.add_argument("--json", action="store_true",
                        help="print machine-readable JSON instead of text")
    parser.add_argument("--only", choices=sorted(CHECKS),
                        help="read just one database (user or system)")
    parser.add_argument("--allowed-only", action="store_true",
                        help="hide denied entries")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--save-snapshot", metavar="FILE",
                       help="save every grant to a new private FILE (a baseline)")
    group.add_argument("--diff", metavar="FILE",
                       help="show what changed since the snapshot in FILE")
    return parser


def check_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    for flag, value in (("--save-snapshot", args.save_snapshot), ("--diff", args.diff)):
        if value == "":
            parser.error("{} needs a file name".format(flag))
    snap = args.save_snapshot or args.diff
    if snap and args.allowed_only:
        # A snapshot without denied grants would make them look removed.
        parser.error("--allowed-only can't be used with --save-snapshot or --diff")
    if args.save_snapshot and args.json:
        parser.error("--json can't be used with --save-snapshot (the file is JSON)")


def main(argv: Optional[List[str]] = None, home: Optional[str] = None,
         signer: Callable = check_signature,
         app_dirs: Optional[List[str]] = None,
         system_db: str = SYSTEM_DB,
         runner: Callable = run_command,
         nested_dirs=(SYSTEM_EXTENSIONS,)) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    check_args(parser, args)
    # Never crash on output: an ASCII-only terminal gets "\u2192" for "→".
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    if home is None:
        home = real_home()

    names = [args.only] if args.only else list(CHECKS)
    sections: List[Section] = []
    for name in names:
        sections.extend(CHECKS[name](home, signer, app_dirs, args.allowed_only, system_db,
                                     runner, nested_dirs))

    if args.save_snapshot:
        try:
            n = snapshot.save_snapshot(sections, args.save_snapshot)
        except snapshot.SnapshotError as e:
            print("cannot save snapshot: {}".format(e), file=sys.stderr)
            return 2
        print("Saved {} grant{} to {}. It lists which apps hold which grants: "
              "keep it private.".format(n, "" if n == 1 else "s", args.save_snapshot))
        for s in sections:
            if s.skipped:
                print("warning: the {} database was skipped ({}), so a later --diff "
                      "can't be compared for it.".format(s.key, _clean(s.skipped)),
                      file=sys.stderr)
        return 0
    if args.diff:
        try:
            old = snapshot.load_snapshot(args.diff)
        except snapshot.SnapshotError as e:
            print("cannot read snapshot: {}".format(e), file=sys.stderr)
            return 2
        diff = snapshot.diff_snapshots(old, snapshot.snapshot_data(sections))
        if args.json:
            print(snapshot.diff_to_json(diff, args.diff, old["taken"]))
        else:
            print(snapshot.format_diff(diff, args.diff, old["taken"]), end="")
        return 0 if diff.compared else 3  # 3: nothing was compared

    if args.json:
        print(to_json(sections))
    else:
        print(format_text(sections, brief=args.brief, inherited=summary(sections)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

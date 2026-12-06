import contextlib
import io
import json
import os
import tempfile
import unittest
from types import SimpleNamespace

import tccaudit
from tests.helpers import make_db


def signer(path):
    return ("developer", "Developer ID Application: Example (AB12)")


class RealHomeTests(unittest.TestCase):
    def test_normal_user(self):
        self.assertEqual(tccaudit.real_home({}, euid=501), os.path.expanduser("~"))

    def test_under_sudo(self):
        fake = lambda name: SimpleNamespace(pw_dir="/Users/" + name)
        self.assertEqual(tccaudit.real_home({"SUDO_USER": "alice"}, euid=0, getpwnam=fake),
                         "/Users/alice")

    def test_unknown_sudo_user_falls_back(self):
        def missing(name):
            raise KeyError(name)
        self.assertEqual(tccaudit.real_home({"SUDO_USER": "ghost"}, euid=0, getpwnam=missing),
                         os.path.expanduser("~"))

    def test_root_without_sudo_user(self):
        self.assertEqual(tccaudit.real_home({}, euid=0), os.path.expanduser("~"))


class MainTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        db_dir = os.path.join(self.home, "Library", "Application Support", "com.apple.TCC")
        os.makedirs(db_dir)
        make_db(os.path.join(db_dir, "TCC.db"), [
            {"service": "kTCCServiceCamera", "client": "com.example.allowed"},
            {"service": "kTCCServiceMicrophone", "client": "com.example.denied",
             "auth_value": 0}])

        # Never the real /Library database: a fake one in the temp home.
        self.system_db = os.path.join(self.home, "system-TCC.db")
        make_db(self.system_db, [
            {"service": "kTCCServiceSystemPolicyAllFiles", "client": "com.apple.Terminal"}])

    def run_main(self, *argv, system_db=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = tccaudit.main(list(argv), home=self.home, signer=signer, app_dirs=[],
                                 system_db=system_db or self.system_db)
        return code, out.getvalue()

    def test_default_report(self):
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("com.example.allowed", out)
        self.assertIn("com.example.denied", out)
        self.assertIn("Windows", out)
        self.assertIn("3 grants (2 allowed), 1 flagged.", out)

    def test_user_section_first_then_system(self):
        out = self.run_main()[1]
        self.assertLess(out.index("user database"), out.index("system database"))

    def test_terminal_fda_flagged(self):
        out = self.run_main("--only", "system")[1]
        self.assertIn("com.apple.Terminal", out)
        self.assertIn("! a terminal holds this", out)
        self.assertNotIn("com.example.allowed", out)

    def test_runner_reaches_the_checks(self):
        make_db(self.system_db + "2", [{"service": "kTCCServiceAccessibility",
                                        "client": "com.example.gone",
                                        "csreq": b"\xfa\xde\x0c\x00x"}])
        seen = []

        def runner(args, input_bytes=None):
            seen.append(args[0])
            if args[0] == "csreq":
                return 0, 'identifier "com.example.gone" and anchor apple generic'
            return 0, ""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            tccaudit.main(["--only", "system"], home=self.home, signer=signer, app_dirs=[],
                          system_db=self.system_db + "2", runner=runner, nested_dirs=[])
        self.assertEqual(seen, ["csreq", "mdfind"])
        self.assertIn("! no app with this bundle ID found", out.getvalue())

    def test_user_skipped_system_still_shown(self):
        os.remove(os.path.join(self.home, "Library", "Application Support",
                               "com.apple.TCC", "TCC.db"))
        out = self.run_main()[1]
        self.assertIn("skipped: not found", out)
        self.assertIn("com.apple.Terminal", out)

    def test_system_skipped_user_still_shown(self):
        out = self.run_main(system_db=os.path.join(self.home, "nope.db"))[1]
        self.assertIn("com.example.allowed", out)
        self.assertIn("skipped: not found", out)

    def test_brief(self):
        self.assertNotIn("Windows", self.run_main("--brief")[1])

    def test_json(self):
        data = json.loads(self.run_main("--json")[1])
        self.assertEqual(len(data["sections"][0]["grants"]), 2)

    def test_allowed_only(self):
        out = self.run_main("--allowed-only")[1]
        self.assertIn("com.example.allowed", out)
        self.assertNotIn("com.example.denied", out)

    def test_only_user(self):
        self.assertIn("user database", self.run_main("--only", "user")[1])

    def test_bad_only_exits(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                self.run_main("--only", "nope")
        self.assertEqual(cm.exception.code, 2)

    def test_missing_database_is_skipped_not_crash(self):
        empty = tempfile.TemporaryDirectory()
        self.addCleanup(empty.cleanup)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = tccaudit.main([], home=empty.name, signer=signer, app_dirs=[],
                                 system_db=self.system_db)
        self.assertEqual(code, 0)
        self.assertIn("skipped: not found", out.getvalue())


class InheritedSummaryCliTests(unittest.TestCase):
    # MainTests' fake databases: Terminal holds Full Disk Access.
    setUp = MainTests.setUp
    run_main = MainTests.run_main

    def test_summary_shown(self):
        out = self.run_main()[1]
        self.assertIn("== What runs with borrowed grants ==", out)
        self.assertIn("Anything you run in com.apple.Terminal inherits: Full Disk Access", out)

    def test_summary_not_in_brief(self):
        self.assertNotIn("borrowed grants", self.run_main("--brief")[1])


class SnapshotCliTests(unittest.TestCase):
    """--save-snapshot and --diff, on the same fake databases."""

    setUp = MainTests.setUp

    def run_both(self, *argv, system_db=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tccaudit.main(list(argv), home=self.home, signer=signer, app_dirs=[],
                                 system_db=system_db or self.system_db)
        return code, out.getvalue(), err.getvalue()

    def snap(self):
        return os.path.join(self.home, "base.json")

    def test_save_then_diff_no_changes(self):
        code, out, _ = self.run_both("--save-snapshot", self.snap())
        self.assertEqual(code, 0)
        self.assertIn("Saved 3 grants to " + self.snap(), out)
        self.assertIn("private", out)
        self.assertNotIn("==", out)  # no report, just the confirmation
        code, out, _ = self.run_both("--diff", self.snap())
        self.assertEqual(code, 0)
        self.assertIn("No changes.", out)
        self.assertIn("0 added, 0 removed, 0 changed.", out)

    def test_diff_sees_a_new_grant(self):
        self.run_both("--save-snapshot", self.snap())
        db = os.path.join(self.home, "Library", "Application Support",
                          "com.apple.TCC", "TCC.db")
        os.remove(db)
        make_db(db, [
            {"service": "kTCCServiceCamera", "client": "com.example.allowed"},
            {"service": "kTCCServiceMicrophone", "client": "com.example.denied",
             "auth_value": 0},
            {"service": "kTCCServiceScreenCapture", "client": "com.example.new"}])
        code, out, _ = self.run_both("--diff", self.snap())
        self.assertEqual(code, 0)
        self.assertIn("Added:", out)
        self.assertIn("com.example.new", out)
        self.assertIn("1 added, 0 removed, 0 changed.", out)

    def test_diff_json(self):
        self.run_both("--save-snapshot", self.snap())
        code, out, _ = self.run_both("--diff", self.snap(), "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["baseline"], self.snap())
        self.assertEqual((data["added"], data["removed"], data["changed"]), ([], [], []))

    def test_diff_with_only_marks_other_database(self):
        self.run_both("--save-snapshot", self.snap())
        code, out, _ = self.run_both("--diff", self.snap(), "--only", "user")
        self.assertEqual(code, 0)
        self.assertIn("system database: not compared (not read in this run)", out)
        self.assertIn("0 added, 0 removed, 0 changed.", out)

    def test_save_refuses_existing_file(self):
        with open(self.snap(), "w") as f:
            f.write("keep")
        code, out, err = self.run_both("--save-snapshot", self.snap())
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)
        with open(self.snap()) as f:
            self.assertEqual(f.read(), "keep")

    def test_diff_bad_snapshot(self):
        code, _, err = self.run_both("--diff", os.path.join(self.home, "nope.json"))
        self.assertEqual(code, 2)
        self.assertIn("cannot read snapshot", err)
        with open(self.snap(), "w") as f:
            f.write("[]")
        code, _, err = self.run_both("--diff", self.snap())
        self.assertEqual(code, 2)
        self.assertIn("not a tccaudit snapshot", err)

    def test_refused_combinations(self):
        for argv in (("--save-snapshot", "a", "--diff", "b"),
                     ("--save-snapshot", "a", "--allowed-only"),
                     ("--diff", "b", "--allowed-only"),
                     ("--save-snapshot", "a", "--json")):
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit) as e:
                    self.run_both(*argv)
                self.assertEqual(e.exception.code, 2)

    def test_save_warns_about_skipped_database(self):
        code, out, err = self.run_both("--save-snapshot", self.snap(),
                                       system_db=os.path.join(self.home, "nope.db"))
        self.assertEqual(code, 0)
        self.assertIn("Saved", out)
        self.assertIn("warning: the system database was skipped", err)
        self.assertIn("can't be compared", err)

    def test_save_no_warning_when_all_read(self):
        _, _, err = self.run_both("--save-snapshot", self.snap())
        self.assertEqual(err, "")

    def test_diff_nothing_compared_exit_3(self):
        nope = os.path.join(self.home, "nope.db")
        self.run_both("--save-snapshot", self.snap(), system_db=nope)
        code, out, _ = self.run_both("--diff", self.snap(), "--only", "system",
                                     system_db=nope)
        self.assertEqual(code, 3)
        self.assertIn("Nothing compared", out)
        self.assertNotIn("No changes.", out)
        code, out, _ = self.run_both("--diff", self.snap(), "--only", "system",
                                     "--json", system_db=nope)
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["compared"], [])

    def test_empty_file_name_refused(self):
        for argv in (("--diff", ""), ("--save-snapshot", "")):
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit) as e:
                    self.run_both(*argv)
                self.assertEqual(e.exception.code, 2)


if __name__ == "__main__":
    unittest.main()

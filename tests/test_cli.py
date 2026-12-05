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

    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = tccaudit.main(list(argv), home=self.home, signer=signer, app_dirs=[])
        return code, out.getvalue()

    def test_default_report(self):
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("com.example.allowed", out)
        self.assertIn("com.example.denied", out)
        self.assertIn("Windows", out)
        self.assertIn("2 grants (1 allowed), 0 flagged.", out)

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
            code = tccaudit.main([], home=empty.name, signer=signer, app_dirs=[])
        self.assertEqual(code, 0)
        self.assertIn("skipped: not found", out.getvalue())


if __name__ == "__main__":
    unittest.main()

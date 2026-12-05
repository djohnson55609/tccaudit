import os
import tempfile
import unittest

import check_system
from tests.helpers import make_db


def signer(path):
    return ("developer", "Developer ID Application: Example (AB12)")


class SystemSectionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "TCC.db")

    def section(self, **kw):
        return check_system.system_section(signer=signer, app_dirs=[], path=self.path, **kw)

    def test_reads_system_database(self):
        make_db(self.path, [{"service": "kTCCServiceSystemPolicyAllFiles",
                             "client": "com.example.backup"}])
        s = self.section()
        self.assertEqual(s.key, "system")
        self.assertIn("system database", s.title)
        self.assertIn("Full Disk Access", s.explanation)
        self.assertEqual(s.skipped, "")
        self.assertEqual([(g.database, g.service_label) for g in s.grants],
                         [("system", "Full Disk Access")])

    def test_missing_database_skipped(self):
        s = self.section()
        self.assertEqual(s.grants, [])
        self.assertIn("not found", s.skipped)

    def test_allowed_only(self):
        make_db(self.path, [
            {"service": "kTCCServiceAccessibility", "client": "a", "auth_value": 2},
            {"service": "kTCCServiceAccessibility", "client": "b", "auth_value": 0}])
        self.assertEqual([g.client for g in self.section(allowed_only=True).grants], ["a"])

    def test_default_path_is_the_real_system_database(self):
        # A fake reader records the path; the real database is never opened.
        seen = []

        def reader(path):
            seen.append(path)
            return []
        check_system.system_section(signer=signer, app_dirs=[], reader=reader)
        self.assertEqual(seen, ["/Library/Application Support/com.apple.TCC/TCC.db"])

    def test_corrupt_database_skipped(self):
        with open(self.path, "wb") as f:
            f.write(b"not sqlite" * 100)
        s = self.section()
        self.assertEqual(s.grants, [])
        self.assertTrue(s.skipped)


if __name__ == "__main__":
    unittest.main()

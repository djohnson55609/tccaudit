import os
import sqlite3
import tempfile
import unittest

import tccdb
from tests.helpers import OLD_SCHEMA, make_db


class ReadAccessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        # A space in the folder name, like "Application Support".
        folder = os.path.join(self.tmp.name, "App Support")
        os.mkdir(folder)
        self.path = os.path.join(folder, "TCC.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_reads_rows(self):
        make_db(self.path, [{"service": "kTCCServiceCamera",
                             "client": "com.example.cam", "last_modified": 1700000000}])
        rows = tccdb.read_access(self.path)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["client"], "com.example.cam")
        self.assertEqual(rows[0]["auth_value"], 2)
        self.assertEqual(rows[0]["indirect_object_identifier"], "UNUSED")
        self.assertEqual(rows[0]["last_modified"], 1700000000)

    def test_sorted_by_service_then_client(self):
        make_db(self.path, [
            {"service": "kTCCServicePhotos", "client": "b"},
            {"service": "kTCCServiceCamera", "client": "z"},
            {"service": "kTCCServiceCamera", "client": "a"},
        ])
        got = [(r["service"], r["client"]) for r in tccdb.read_access(self.path)]
        self.assertEqual(got, [("kTCCServiceCamera", "a"), ("kTCCServiceCamera", "z"),
                               ("kTCCServicePhotos", "b")])

    def test_old_schema_fills_missing_optional_columns(self):
        make_db(self.path, [{"service": "s", "client": "c"}], schema=OLD_SCHEMA)
        row = tccdb.read_access(self.path)[0]
        self.assertIsNone(row["indirect_object_identifier"])
        self.assertIsNone(row["last_modified"])
        self.assertIsNone(row["csreq"])

    def test_missing_required_column_raises(self):
        conn = sqlite3.connect(self.path)
        conn.execute("CREATE TABLE access (service TEXT, client TEXT)")
        conn.close()
        with self.assertRaises(tccdb.TCCDBError) as cm:
            tccdb.read_access(self.path)
        self.assertIn("unexpected schema", str(cm.exception))

    def test_no_access_table_raises(self):
        conn = sqlite3.connect(self.path)
        conn.execute("CREATE TABLE other (x)")
        conn.close()
        with self.assertRaises(tccdb.TCCDBError):
            tccdb.read_access(self.path)

    def test_not_a_database_raises(self):
        with open(self.path, "wb") as f:
            f.write(b"this is not sqlite" * 100)
        with self.assertRaises(tccdb.TCCDBError):
            tccdb.read_access(self.path)

    def test_missing_file_says_not_found(self):
        with self.assertRaises(tccdb.TCCDBError) as cm:
            tccdb.read_access(self.path)
        self.assertIn("not found", str(cm.exception))
        self.assertNotIn("Full Disk Access", str(cm.exception))

    def test_blocked_stat_gives_fda_hint(self):
        # Without FDA, macOS refuses even to stat the file.
        def blocked(path):
            raise PermissionError(1, "Operation not permitted")
        with self.assertRaises(tccdb.TCCDBError) as cm:
            tccdb.read_access(self.path, stat=blocked)
        self.assertIn("Full Disk Access", str(cm.exception))

    def test_authorization_denied_gives_fda_hint(self):
        make_db(self.path, [])

        def denied(*args, **kwargs):
            raise sqlite3.OperationalError("authorization denied")
        with self.assertRaises(tccdb.TCCDBError) as cm:
            tccdb.read_access(self.path, connect=denied)
        self.assertIn("Full Disk Access", str(cm.exception))

    def test_opens_read_only(self):
        make_db(self.path, [{"service": "s", "client": "c"}])
        with open(self.path, "rb") as f:
            before = f.read()
        mtime = os.stat(self.path).st_mtime_ns
        calls = []

        def spy(*args, **kwargs):
            calls.append((args, kwargs))
            return sqlite3.connect(*args, **kwargs)
        tccdb.read_access(self.path, connect=spy)
        self.assertTrue(calls[0][0][0].endswith("?mode=ro"))
        self.assertTrue(calls[0][1].get("uri"))
        with open(self.path, "rb") as f:
            self.assertEqual(f.read(), before)
        self.assertEqual(os.stat(self.path).st_mtime_ns, mtime)
        # No journal or WAL files left next to it.
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.path))), ["TCC.db"])


if __name__ == "__main__":
    unittest.main()

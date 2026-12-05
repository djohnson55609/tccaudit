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

    # --- Lesson 1 review fixes ---

    def test_other_stat_errors_are_tccdberror(self):
        for exc in (NotADirectoryError(20, "Not a directory"), OSError(62, "loop"),
                    ValueError("embedded null byte")):
            def bad(path, exc=exc):
                raise exc
            with self.assertRaises(tccdb.TCCDBError):
                tccdb.read_access(self.path, stat=bad)

    def test_home_is_a_file(self):
        home = os.path.join(self.tmp.name, "homefile")
        open(home, "w").close()
        with self.assertRaises(tccdb.TCCDBError):
            tccdb.read_access(os.path.join(home, tccdb.USER_DB))

    def test_directory_is_not_a_database(self):
        os.mkdir(self.path)
        with self.assertRaises(tccdb.TCCDBError) as cm:
            tccdb.read_access(self.path)
        self.assertIn("not a file", str(cm.exception))

    def test_unable_to_open_names_both_causes(self):
        make_db(self.path, [])

        def fails(*args, **kwargs):
            raise sqlite3.OperationalError("unable to open database file")
        with self.assertRaises(tccdb.TCCDBError) as cm:
            tccdb.read_access(self.path, connect=fails)
        self.assertIn("Full Disk Access", str(cm.exception))
        self.assertIn("not a usable database", str(cm.exception))

    def test_invalid_utf8_row_does_not_hide_the_rest(self):
        make_db(self.path, [{"service": "kTCCServiceCamera", "client": "good"}])
        conn = sqlite3.connect(self.path)
        conn.execute("INSERT INTO access (service, client, client_type, auth_value, "
                     "auth_reason, auth_version) VALUES "
                     "('kTCCServicePhotos', CAST(X'61FF62' AS TEXT), 0, 2, 2, 1)")
        conn.commit()
        conn.close()
        rows = tccdb.read_access(self.path)
        self.assertEqual([r["client"] for r in rows], ["good", "a\ufffdb"])

    def test_leading_double_slash(self):
        make_db(self.path, [{"service": "s", "client": "c"}])
        self.assertEqual(len(tccdb.read_access("/" + self.path)), 1)


class RedirectNotesTests(unittest.TestCase):
    """Lesson 5: old bypasses pointed tccd at a database the attacker made."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        self.tcc = os.path.join(self.home, "Library", "Application Support", "com.apple.TCC")
        self.db = os.path.join(self.tcc, "TCC.db")

    def test_normal_folders_no_notes(self):
        os.makedirs(self.tcc)
        self.assertEqual(tccdb.redirect_notes(self.db), [])

    def test_missing_folders_no_notes(self):
        self.assertEqual(tccdb.redirect_notes(self.db), [])

    def test_symlinked_tcc_folder(self):
        os.makedirs(os.path.dirname(self.tcc))
        os.makedirs(os.path.join(self.home, "fake"))
        os.symlink(os.path.join(self.home, "fake"), self.tcc)
        notes = tccdb.redirect_notes(self.db)
        self.assertEqual(len(notes), 1)
        self.assertTrue(notes[0].startswith(self.tcc + " is a symlink"))

    def test_symlinked_library(self):
        os.makedirs(os.path.join(self.home, "fake", "Application Support", "com.apple.TCC"))
        os.symlink(os.path.join(self.home, "fake"), os.path.join(self.home, "Library"))
        notes = tccdb.redirect_notes(self.db)
        self.assertEqual(len(notes), 1)
        self.assertIn(os.path.join(self.home, "Library") + " is a symlink", notes[0])

    def test_symlinked_database_file(self):
        os.makedirs(self.tcc)
        open(os.path.join(self.home, "other.db"), "w").close()
        os.symlink(os.path.join(self.home, "other.db"), self.db)
        notes = tccdb.redirect_notes(self.db)
        self.assertEqual(len(notes), 1)
        self.assertIn("TCC.db is a symlink", notes[0])

    def test_mount_point(self):
        os.makedirs(self.tcc)
        library = os.path.join(self.home, "Library")
        notes = tccdb.redirect_notes(self.db, ismount=lambda p: p == library)
        self.assertEqual(len(notes), 1)
        self.assertIn(library + " is a mount point", notes[0])

    def test_stops_at_library(self):
        # The home folder itself may live on another volume: not a sign.
        os.makedirs(self.tcc)
        notes = tccdb.redirect_notes(self.db, ismount=lambda p: p == self.home)
        self.assertEqual(notes, [])

    def test_errors_are_not_notes(self):
        def boom(path):
            raise OSError("nope")
        self.assertEqual(tccdb.redirect_notes(self.db, islink=boom, ismount=boom), [])


if __name__ == "__main__":
    unittest.main()

import json
import os
import stat
import tempfile
import unittest
from datetime import datetime

import snapshot
from finding import Grant, Section
from snapshot import (SnapshotError, diff_snapshots, diff_to_json, format_diff,
                      load_snapshot, save_snapshot, snapshot_data)

NOW = datetime(2026, 12, 5, 16, 40)


def grant(**kw):
    base = dict(database="user", service="kTCCServiceSystemPolicyDocumentsFolder",
                service_label="Documents folder", risk="medium",
                client="com.tccaudit.lab.peek", client_type="bundle id",
                allowed="allowed", reason="answered the prompt",
                last_modified="2026-12-05 16:26",
                client_path="/Users/alice/Applications/TCCAuditPeek.app",
                signature="adhoc", requirement="cdhash H\"ea9a71f3\"",
                requirement_check="matches", flags=["ad-hoc signed program"])
    base.update(kw)
    return Grant(**base)


def section(grants, key="user", **kw):
    return Section(key=key, title=key + " database", explanation="why",
                   grants=grants, **kw)


def data(*sections):
    return snapshot_data(list(sections), now=NOW)


class TempDir(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def path(self, name="base.json"):
        return os.path.join(self.dir, name)

    def write_json(self, obj, name="base.json"):
        with open(self.path(name), "w") as f:
            json.dump(obj, f)
        return self.path(name)


class SaveTests(TempDir):
    def test_saves_and_counts(self):
        n = save_snapshot([section([grant(), grant(client="b")]),
                           section([], key="system", skipped="no FDA")],
                          self.path(), now=NOW)
        self.assertEqual(n, 2)
        loaded = load_snapshot(self.path())
        self.assertEqual(loaded["format"], "tccaudit-snapshot")
        self.assertEqual(loaded["version"], 1)
        self.assertEqual(loaded["taken"], "2026-12-05 16:40")
        self.assertEqual([s["key"] for s in loaded["sections"]], ["user", "system"])

    def test_private_even_with_open_umask(self):
        old = os.umask(0)
        try:
            save_snapshot([section([grant()])], self.path(), now=NOW)
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(os.stat(self.path()).st_mode), 0o600)

    def test_never_overwrites(self):
        with open(self.path(), "w") as f:
            f.write("keep me")
        with self.assertRaises(SnapshotError) as e:
            save_snapshot([section([])], self.path(), now=NOW)
        self.assertIn("already exists", str(e.exception))
        with open(self.path()) as f:
            self.assertEqual(f.read(), "keep me")

    def test_refuses_symlink_even_dangling(self):
        target = self.path("elsewhere")
        os.symlink(target, self.path())
        with self.assertRaises(SnapshotError):
            save_snapshot([section([])], self.path(), now=NOW)
        self.assertFalse(os.path.exists(target))

    def test_missing_folder_is_an_error_not_a_traceback(self):
        with self.assertRaises(SnapshotError) as e:
            save_snapshot([section([])], self.path("no/such/x.json"), now=NOW)
        self.assertIn("cannot write", str(e.exception))

    def test_write_failure_leaves_no_file(self):
        def failing_write(fd, data):
            raise OSError(28, "No space left on device")
        with self.assertRaises(SnapshotError):
            save_snapshot([section([grant()])], self.path(), now=NOW,
                          write=failing_write)
        self.assertFalse(os.path.lexists(self.path()))


class LoadTests(TempDir):
    def good(self, **change):
        d = data(section([grant()]))
        d.update(change)
        return d

    def assertRejected(self, obj, words=""):
        path = self.write_json(obj)
        with self.assertRaises(SnapshotError) as e:
            load_snapshot(path)
        self.assertIn(words, str(e.exception))

    def test_round_trip(self):
        path = self.write_json(self.good())
        loaded = load_snapshot(path)
        self.assertEqual(loaded["taken"], "2026-12-05 16:40")
        # Only what the diff uses is kept from each section.
        self.assertEqual(loaded["sections"],
                         [{"key": "user", "skipped": "", "grants": [grant().to_dict()]}])

    def test_missing_file(self):
        with self.assertRaises(SnapshotError) as e:
            load_snapshot(self.path("nope.json"))
        self.assertIn("cannot open", str(e.exception))

    def test_folder_and_fifo_refused_without_hanging(self):
        with self.assertRaises(SnapshotError):
            load_snapshot(self.dir)
        fifo = self.path("fifo")
        os.mkfifo(fifo)
        with self.assertRaises(SnapshotError) as e:
            load_snapshot(fifo)
        self.assertIn("not a regular file", str(e.exception))

    def test_too_big(self):
        path = self.write_json(self.good())
        with self.assertRaises(SnapshotError) as e:
            load_snapshot(path, max_bytes=10)
        self.assertIn("too big", str(e.exception))

    def test_not_json_or_not_utf8(self):
        with open(self.path(), "wb") as f:
            f.write(b"{nope")
        with self.assertRaises(SnapshotError):
            load_snapshot(self.path())
        with open(self.path(), "wb") as f:
            f.write(b'{"a": "\xff"}')
        with self.assertRaises(SnapshotError):
            load_snapshot(self.path())

    def test_deep_nesting_and_huge_numbers(self):
        with open(self.path(), "w") as f:
            f.write("[" * 100000 + "]" * 100000)
        with self.assertRaises(SnapshotError):
            load_snapshot(self.path())
        with open(self.path(), "w") as f:
            f.write('{"version": ' + "9" * 5000 + "}")
        with self.assertRaises(SnapshotError):
            load_snapshot(self.path())

    def test_wrong_shapes(self):
        self.assertRejected([], "not a tccaudit snapshot")
        self.assertRejected({"sections": []}, "not a tccaudit snapshot")
        self.assertRejected(self.good(format="pershunt"), "not a tccaudit snapshot")
        self.assertRejected(self.good(version=2), "version")
        self.assertRejected(self.good(version=True), "version")
        self.assertRejected(self.good(taken=5), "taken")
        self.assertRejected(self.good(sections={}), "sections")
        self.assertRejected(self.good(sections=[1]), "section")
        self.assertRejected(self.good(sections=[{"key": 1, "grants": []}]), "key")
        self.assertRejected(self.good(sections=[{"key": "user", "grants": {}}]),
                            "grants")
        self.assertRejected(self.good(sections=[{"key": "user", "grants": [],
                                                 "skipped": 3}]), "skipped")
        self.assertRejected(self.good(sections=[{"key": "user", "grants": []},
                                                {"key": "user", "grants": []}]),
                            "twice")

    def test_wrong_grant_field_types(self):
        for name, value in (("client", 5), ("flags", "x"), ("flags", [1]),
                            ("entitlements", {}), ("electron", []),
                            ("electron", {"run_as_node": "yes"}),
                            ("runtime", "no"), ("database", None)):
            g = grant().to_dict()
            g[name] = value
            with self.subTest(field=name, value=value):
                self.assertRejected(self.good(sections=[
                    {"key": "user", "grants": [g]}]), name)
        self.assertRejected(self.good(sections=[{"key": "user", "grants": ["x"]}]),
                            "grant")

    def test_unknown_keys_dropped_missing_filled(self):
        g = {"database": "user", "service": "kTCCServiceCamera", "client": "a",
             "future_field": "x"}
        path = self.write_json(self.good(sections=[{"key": "user", "grants": [g]}]))
        loaded = load_snapshot(path)["sections"][0]["grants"][0]
        self.assertNotIn("future_field", loaded)
        self.assertEqual(loaded["flags"], [])
        self.assertEqual(loaded["client_type"], "")
        self.assertIsNone(loaded["runtime"])


class LoadSpeedTests(TempDir):
    def test_many_sections_load_fast(self):
        # A tampered file with many sections must not take quadratic time.
        import time
        secs = [{"key": "k{}".format(i), "grants": []} for i in range(20000)]
        path = self.write_json({"format": snapshot.FORMAT, "version": snapshot.VERSION,
                                "taken": "t", "sections": secs})
        start = time.monotonic()
        load_snapshot(path)
        self.assertLess(time.monotonic() - start, 1.0)


class DiffTests(unittest.TestCase):
    def test_no_changes(self):
        d = diff_snapshots(data(section([grant()])), data(section([grant()])))
        self.assertEqual((d.added, d.removed, d.changed, d.not_compared),
                         ([], [], [], []))

    def test_added_and_removed(self):
        old = data(section([grant(client="gone")]))
        new = data(section([grant(client="new")]))
        d = diff_snapshots(old, new)
        self.assertEqual([g["client"] for g in d.added], ["new"])
        self.assertEqual([g["client"] for g in d.removed], ["gone"])
        self.assertEqual(d.changed, [])

    def test_identity_includes_type_target_and_database(self):
        old = data(section([grant()]))
        for change in ({"client_type": "path"}, {"target": "com.apple.finder"},
                       {"service": "kTCCServiceCamera"}):
            with self.subTest(change=change):
                d = diff_snapshots(old, data(section([grant(**change)])))
                self.assertEqual((len(d.added), len(d.removed)), (1, 1))

    def test_changed_each_compared_field(self):
        for name, value in (("allowed", "denied"), ("reason", "set in System Settings"),
                            ("last_modified", "2026-12-05 16:31"),
                            ("requirement_check", "does not match"),
                            ("signature", "developer"), ("client_path", ""),
                            ("runtime", False), ("entitlements", ["get-task-allow"]),
                            ("electron", {"run_as_node": True}),
                            ("flags", []), ("error", "odd row")):
            with self.subTest(field=name):
                d = diff_snapshots(data(section([grant()])),
                                   data(section([grant(**{name: value})])))
                self.assertEqual(len(d.changed), 1)
                self.assertEqual(d.changed[0].fields, [name])

    def test_label_and_risk_ignored(self):
        d = diff_snapshots(data(section([grant()])),
                           data(section([grant(service_label="Docs", risk="high")])))
        self.assertEqual(d.changed, [])

    def test_resigned_app_is_a_change(self):
        new = grant(requirement_check="does not match",
                    flags=["ad-hoc signed program", "doesn't satisfy"])
        d = diff_snapshots(data(section([grant()])), data(section([new])))
        self.assertEqual(d.changed[0].fields, ["requirement_check", "flags"])

    def test_duplicates_never_dropped(self):
        a, b = grant(allowed="allowed"), grant(allowed="denied")
        d = diff_snapshots(data(section([a])), data(section([a, b])))
        self.assertEqual([g["allowed"] for g in d.added], ["denied"])
        self.assertEqual(d.removed, [])
        d = diff_snapshots(data(section([a, b])), data(section([a])))
        self.assertEqual([g["allowed"] for g in d.removed], ["denied"])

    def test_skipped_or_missing_sections_not_compared(self):
        full = section([grant()])
        skipped = section([], skipped="blocked: grant Full Disk Access")
        cases = (
            (data(skipped), data(full), "skipped in the baseline"),
            (data(full), data(skipped), "skipped in this run"),
            (data(full), data(), "not read in this run"),
            (data(), data(full), "not in the baseline"),
        )
        for old, new, words in cases:
            with self.subTest(words=words):
                d = diff_snapshots(old, new)
                self.assertEqual((d.added, d.removed, d.changed), ([], [], []))
                self.assertEqual(len(d.not_compared), 1)
                self.assertIn("user database", d.not_compared[0])
                self.assertIn(words, d.not_compared[0])

    def test_compared_lists_sections_read_in_both(self):
        both = data(section([grant()]), section([], key="system"))
        d = diff_snapshots(both, data(section([grant()])))
        self.assertEqual(d.compared, ["user"])
        skipped = section([], skipped="no FDA")
        d = diff_snapshots(data(skipped), data(skipped))
        self.assertEqual(d.compared, [])

    def test_other_section_still_compared(self):
        old = data(section([grant()]), section([grant(database="system")], key="system"))
        new = data(section([grant()]))  # e.g. --only user
        d = diff_snapshots(old, new)
        self.assertEqual(d.removed, [])
        self.assertIn("system database", d.not_compared[0])


class FormatTests(unittest.TestCase):
    def diff(self, old, new):
        return diff_snapshots(data(section(old)), data(section(new)))

    def test_no_changes(self):
        out = format_diff(self.diff([grant()], [grant()]), "base.json", "2026-12-01 09:00")
        self.assertIn("== Changes since base.json (taken 2026-12-01 09:00) ==", out)
        self.assertIn("No changes.", out)
        self.assertIn("0 added, 0 removed, 0 changed.", out)

    def test_added_shows_full_grant_with_flags(self):
        out = format_diff(self.diff([], [grant()]), "b", "t")
        self.assertIn("Added:", out)
        self.assertIn("Documents folder", out)
        self.assertIn("[user database]", out)
        self.assertIn("! ad-hoc signed program", out)
        self.assertIn("1 added, 0 removed, 0 changed.", out)

    def test_changed_shows_old_and_new(self):
        new = grant(allowed="denied", requirement_check="does not match",
                    flags=["ad-hoc signed program", "doesn't satisfy"])
        out = format_diff(self.diff([grant()], [new]), "b", "t")
        self.assertIn("Changed:", out)
        self.assertIn("Documents folder: com.tccaudit.lab.peek  [user database]", out)
        self.assertIn("allowed: allowed -> denied", out)
        self.assertIn("requirement_check: matches -> does not match", out)
        self.assertIn("new flag: doesn't satisfy", out)

    def test_flag_gone_and_odd_values(self):
        new = grant(flags=[], runtime=True, entitlements=[], client_path="")
        out = format_diff(self.diff([grant()], [new]), "b", "t")
        self.assertIn("flag gone: ad-hoc signed program", out)
        self.assertIn("runtime: (none) -> yes", out)
        self.assertIn("client_path: /Users/alice/Applications/TCCAuditPeek.app -> (empty)",
                      out)

    def test_nothing_compared_is_not_no_changes(self):
        skipped = section([], skipped="no FDA")
        out = format_diff(diff_snapshots(data(skipped), data(skipped)), "b", "t")
        self.assertNotIn("No changes.", out)
        self.assertIn("Nothing compared: no database was read in both runs.", out)

    def test_not_compared_listed(self):
        d = diff_snapshots(data(section([], skipped="no FDA")), data(section([grant()])))
        out = format_diff(d, "b", "t")
        self.assertIn("! user database: not compared (skipped in the baseline: no FDA)",
                      out)

    def test_snapshot_text_is_escaped(self):
        evil = "x\n    ! forged flag\x1b[8m"
        out = format_diff(self.diff([grant(client=evil)], [grant(client=evil,
                                                                 allowed=evil)]),
                          "b\x1b[2J", "t\n")
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\n    ! forged", out)
        out = format_diff(self.diff([], [grant(client=evil, flags=[evil])]), "b", "t")
        self.assertNotIn("\x1b", out)
        out = format_diff(diff_snapshots(data(section([], skipped=evil)),
                                         data(section([]))), "b", "t")
        self.assertNotIn("\x1b", out)

    def test_json(self):
        d = self.diff([grant(client="gone")], [grant(client="n")])
        out = json.loads(diff_to_json(d, "base.json", "2026-12-01 09:00"))
        self.assertEqual(out["baseline"], "base.json")
        self.assertEqual(out["taken"], "2026-12-01 09:00")
        self.assertEqual([g["client"] for g in out["added"]], ["n"])
        self.assertEqual([g["client"] for g in out["removed"]], ["gone"])
        self.assertEqual(out["changed"], [])
        self.assertEqual(out["not_compared"], [])
        self.assertEqual(out["compared"], ["user"])
        d = self.diff([grant()], [grant(allowed="denied")])
        out = json.loads(diff_to_json(d, "b", "t"))
        self.assertEqual(out["changed"][0]["fields"], ["allowed"])
        self.assertEqual(out["changed"][0]["new"]["allowed"], "denied")


if __name__ == "__main__":
    unittest.main()

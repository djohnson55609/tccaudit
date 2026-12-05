import os
import plistlib
import tempfile
import unittest

import clients


def make_app(folder, name, bundle_id, binary=False):
    contents = os.path.join(folder, name, "Contents")
    os.makedirs(contents)
    with open(os.path.join(contents, "Info.plist"), "wb") as f:
        plistlib.dump({"CFBundleIdentifier": bundle_id}, f,
                      fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML)
    return os.path.join(folder, name)


class AppIndexTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.apps = os.path.join(tmp.name, "Applications")
        self.utils = os.path.join(self.apps, "Utilities")
        os.makedirs(self.utils)
        self.one = make_app(self.apps, "One.app", "com.example.one")
        self.two = make_app(self.utils, "Two.app", "com.example.two", binary=True)
        self.dirs = [self.apps, self.utils, os.path.join(tmp.name, "nope")]

    def test_finds_apps_in_each_folder(self):
        index = clients.build_index(self.dirs)
        self.assertEqual(index["com.example.one"], self.one)
        self.assertEqual(index["com.example.two"], self.two)

    def test_broken_info_plist_skipped(self):
        broken = os.path.join(self.apps, "Broken.app", "Contents")
        os.makedirs(broken)
        with open(os.path.join(broken, "Info.plist"), "wb") as f:
            f.write(b"<plist><dict>")
        index = clients.build_index(self.dirs)
        self.assertEqual(len(index), 2)

    def test_non_app_entries_ignored(self):
        os.mkdir(os.path.join(self.apps, "Folder"))
        open(os.path.join(self.apps, ".DS_Store"), "w").close()
        self.assertEqual(len(clients.build_index(self.dirs)), 2)

    def test_non_string_bundle_id_ignored(self):
        contents = os.path.join(self.apps, "Odd.app", "Contents")
        os.makedirs(contents)
        with open(os.path.join(contents, "Info.plist"), "wb") as f:
            plistlib.dump({"CFBundleIdentifier": 42}, f)
        self.assertEqual(len(clients.build_index(self.dirs)), 2)

    def test_fifo_info_plist_does_not_hang(self):
        # ~/Applications is user-writable: a named pipe must not freeze us.
        contents = os.path.join(self.apps, "Pipe.app", "Contents")
        os.makedirs(contents)
        os.mkfifo(os.path.join(contents, "Info.plist"))
        self.assertEqual(len(clients.build_index(self.dirs)), 2)

    def test_first_folder_wins_on_duplicates(self):
        make_app(self.utils, "OneCopy.app", "com.example.one")
        self.assertEqual(clients.build_index(self.dirs)["com.example.one"], self.one)

    def test_default_dirs_include_home(self):
        dirs = clients.default_app_dirs("/Users/alice")
        self.assertIn("/Applications", dirs)
        self.assertIn("/System/Applications/Utilities", dirs)
        self.assertIn("/Users/alice/Applications", dirs)

    def test_default_dirs_include_core_services(self):
        # Finder and System Events live here: Lesson 4's Automation targets.
        self.assertIn("/System/Library/CoreServices",
                      clients.default_app_dirs("/Users/alice"))


class FindElsewhereTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app = os.path.join(tmp.name, "Found.app")
        os.mkdir(self.app)

    def runner(self, output, raises=None):
        calls = []

        def run(args, input_bytes=None):
            calls.append(args)
            if raises:
                raise raises
            return 0, output
        run.calls = calls
        return run

    def test_first_existing_app(self):
        run = self.runner("/nope/Gone.app\n" + self.app + "\n")
        self.assertEqual(clients.find_elsewhere("com.example.x", run), self.app)
        self.assertEqual(run.calls, [["mdfind", "kMDItemCFBundleIdentifier == 'com.example.x'"]])

    def test_nothing_found(self):
        self.assertEqual(clients.find_elsewhere("com.example.x", self.runner("")), "")

    def test_non_app_results_ignored(self):
        self.assertEqual(clients.find_elsewhere("com.example.x",
                                                self.runner("/usr/bin/true\n")), "")

    def test_unsafe_ids_never_queried(self):
        for bad in ("a'b", 'a"b', "a\\b", "a*", ""):
            run = self.runner(self.app)
            self.assertEqual(clients.find_elsewhere(bad, run), "", bad)
            self.assertEqual(run.calls, [], bad)

    def test_trash_ignored(self):
        trash = os.path.join(os.path.dirname(self.app), ".Trash", "Old.app")
        os.makedirs(trash)
        self.assertEqual(clients.find_elsewhere("com.example.x", self.runner(trash + "\n")), "")

    def test_bundle_kinds_accepted(self):
        for name in ("Ext.systemextension", "Share.appex", "Svc.xpc"):
            path = os.path.join(os.path.dirname(self.app), name)
            os.mkdir(path)
            self.assertEqual(clients.find_elsewhere("com.example.x", self.runner(path)), path)

    def test_candidates_lists_all(self):
        other = os.path.join(os.path.dirname(self.app), "Other.app")
        os.mkdir(other)
        run = self.runner(self.app + "\n" + other + "\n")
        self.assertEqual(clients.candidates("com.example.x", run), [self.app, other])

    def test_mdfind_failure(self):
        def run(args, input_bytes=None):
            return 1, self.app
        self.assertEqual(clients.find_elsewhere("com.example.x", run), "")

    def test_runner_errors(self):
        import subprocess
        for exc in (OSError("x"), subprocess.TimeoutExpired("mdfind", 10)):
            self.assertEqual(clients.find_elsewhere("com.example.x", self.runner("", exc)), "")


class NestedIndexTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.app = make_app(self.root, "Browser.app", "com.example.browser")
        helpers = os.path.join(self.app, "Contents", "Frameworks", "B.framework",
                               "Versions", "1.0", "Helpers")
        os.makedirs(helpers)
        self.helper = make_app(helpers, "Browser Helper.app", "com.example.browser.helper")
        login = os.path.join(self.app, "Contents", "Library", "LoginItems")
        os.makedirs(login)
        self.login = make_app(login, "Agent.app", "com.example.browser.agent")
        self.sysext_dir = os.path.join(self.root, "SystemExtensions")
        uuid_dir = os.path.join(self.sysext_dir, "1234-ABCD")
        os.makedirs(uuid_dir)
        self.ext = make_app(uuid_dir, "Guard.systemextension", "com.example.guard")

    def test_finds_nested_helpers_and_system_extensions(self):
        nested = clients.build_nested_index([self.app], [self.sysext_dir])
        self.assertEqual(nested["com.example.browser.helper"], self.helper)
        self.assertEqual(nested["com.example.browser.agent"], self.login)
        self.assertEqual(nested["com.example.guard"], self.ext)

    def test_symlinked_folders_not_followed(self):
        os.symlink(self.root, os.path.join(self.app, "Contents", "Loop"))
        nested = clients.build_nested_index([self.app], [])
        self.assertIn("com.example.browser.helper", nested)

    def test_missing_dirs_fine(self):
        self.assertEqual(clients.build_nested_index([os.path.join(self.root, "nope.app")],
                                                    [os.path.join(self.root, "nope")]), {})


class ResolveTests(unittest.TestCase):
    def test_bundle_id_found(self):
        self.assertEqual(clients.resolve("com.example.one", 0,
                                         {"com.example.one": "/Applications/One.app"}),
                         "/Applications/One.app")

    def test_bundle_id_not_found(self):
        self.assertEqual(clients.resolve("com.example.gone", 0, {}), "")

    def test_path_client_returned_as_is(self):
        self.assertEqual(clients.resolve("/usr/local/bin/tool", 1, {}), "/usr/local/bin/tool")

    def test_unknown_type(self):
        self.assertEqual(clients.resolve("x", 7, {"x": "/A.app"}), "")

    def test_type_names(self):
        self.assertEqual(clients.type_name(0), "bundle id")
        self.assertEqual(clients.type_name(1), "path")
        self.assertEqual(clients.type_name(9), "type 9")


if __name__ == "__main__":
    unittest.main()

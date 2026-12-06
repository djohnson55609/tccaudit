import os
import plistlib
import tempfile
import unittest

import check_user
import electron
from signing import CodeTraits
from tests.helpers import make_db


_real_code_traits = check_user.code_traits


def setUpModule():
    # Tests here pass fake signers but often the real runner: make sure no
    # test can reach the real codesign through code_traits by accident.
    check_user.code_traits = lambda path, runner=None: CodeTraits()


def tearDownModule():
    check_user.code_traits = _real_code_traits

APP = "/Applications/Example.app"


class FakeSigner:
    """Returns a fixed (category, signer) per path and records calls."""

    def __init__(self, by_path=None):
        self.by_path = by_path or {}
        self.calls = []

    def __call__(self, path):
        self.calls.append(path)
        return self.by_path.get(path, ("developer", "Developer ID Application: Example (AB12)"))


def row(**kw):
    base = {"service": "kTCCServiceCamera", "client": "com.example.app",
            "client_type": 0, "auth_value": 2, "auth_reason": 2,
            "indirect_object_identifier": "UNUSED", "last_modified": None}
    base.update(kw)
    return base


class RowsToGrantsTests(unittest.TestCase):
    def grants(self, rows, signer=None, index=None):
        return check_user.rows_to_grants(rows, "user", signer or FakeSigner(),
                                         {"com.example.app": APP} if index is None else index)

    def test_basic_fields(self):
        g = self.grants([row()])[0]
        self.assertEqual(g.database, "user")
        self.assertEqual(g.service_label, "Camera")
        self.assertEqual(g.risk, "medium")
        self.assertEqual(g.client_type, "bundle id")
        self.assertEqual(g.allowed, "allowed")
        self.assertEqual(g.reason, "answered the prompt")
        self.assertEqual(g.client_path, APP)
        self.assertEqual(g.signature, "developer")
        self.assertIn("Example", g.signer)
        self.assertEqual(g.target, "")
        self.assertEqual(g.flags, [])

    def test_date_formatted(self):
        g = self.grants([row(last_modified=1700000000)])[0]
        self.assertRegex(g.last_modified, r"^2023-11-1[45] \d\d:\d\d$")

    def test_bad_date_kept_as_text(self):
        g = self.grants([row(last_modified=10 ** 30)])[0]
        self.assertEqual(g.last_modified, str(10 ** 30))

    def test_target_shown_when_used(self):
        g = self.grants([row(service="kTCCServiceAppleEvents",
                             indirect_object_identifier="com.apple.finder")])[0]
        self.assertEqual(g.target, "com.apple.finder")

    def test_unresolved_bundle_not_found_not_flagged(self):
        signer = FakeSigner()
        g = self.grants([row(client="com.example.gone")], signer=signer)[0]
        self.assertEqual(g.signature, "not found")
        self.assertEqual(g.flags, [])
        self.assertEqual(signer.calls, [])

    def test_signature_checked_once_per_path(self):
        signer = FakeSigner()
        self.grants([row(), row(service="kTCCServiceMicrophone")], signer=signer)
        self.assertEqual(signer.calls, [APP])

    def test_flag_adhoc(self):
        g = self.grants([row()], signer=FakeSigner({APP: ("adhoc", "")}))[0]
        self.assertEqual(g.flags, [check_user.FLAG_ADHOC])

    def test_flag_unsigned(self):
        g = self.grants([row()], signer=FakeSigner({APP: ("unsigned", "")}))[0]
        self.assertEqual(g.flags, [check_user.FLAG_UNSIGNED])

    def test_flag_temp_dir(self):
        g = self.grants([row(client="/private/tmp/x/tool", client_type=1)])[0]
        self.assertIn(check_user.FLAG_TEMP_DIR, g.flags)
        self.assertEqual(g.client_type, "path")
        self.assertEqual(g.client_path, "/private/tmp/x/tool")

    def test_flag_shared_dir(self):
        g = self.grants([row(client="/Users/Shared/tool", client_type=1)])[0]
        self.assertIn(check_user.FLAG_TEMP_DIR, g.flags)

    def test_flag_per_user_tmpdir(self):
        g = self.grants([row(client="/private/var/folders/ab/xyz/T/tool", client_type=1)])[0]
        self.assertIn(check_user.FLAG_TEMP_DIR, g.flags)

    def test_temp_dir_ignores_case(self):
        # The default macOS file system ignores case: /users/shared is /Users/Shared.
        g = self.grants([row(client="/users/SHARED/tool", client_type=1)])[0]
        self.assertIn(check_user.FLAG_TEMP_DIR, g.flags)

    def test_flag_hidden_dir(self):
        g = self.grants([row(client="/Users/alice/.cache/tool", client_type=1)])[0]
        self.assertIn(check_user.FLAG_HIDDEN_DIR, g.flags)

    def test_hidden_file_name_alone_not_flagged(self):
        g = self.grants([row(client="/Users/alice/bin/.tool", client_type=1)])[0]
        self.assertNotIn(check_user.FLAG_HIDDEN_DIR, g.flags)

    def test_denied_grant_never_flagged(self):
        g = self.grants([row(auth_value=0, client="/tmp/tool", client_type=1)],
                        signer=FakeSigner({"/tmp/tool": ("unsigned", "")}))[0]
        self.assertEqual(g.allowed, "denied")
        self.assertEqual(g.flags, [])

    def test_unconfirmed_numbers_shown_raw(self):
        g = self.grants([row(auth_value=5, auth_reason=3)])[0]
        self.assertEqual(g.allowed, "value 5")
        self.assertEqual(g.reason, "reason 3")

    def test_order_by_risk_then_label(self):
        rows = [row(service="kTCCServiceLiverpool"),
                row(service="kTCCServiceMicrophone"),
                row(service="kTCCServiceFocusStatus"),
                row(service="kTCCServiceAccessibility"),
                row(service="kTCCServiceCamera")]
        labels = [g.service for g in self.grants(rows)]
        self.assertEqual(labels, ["kTCCServiceAccessibility", "kTCCServiceCamera",
                                  "kTCCServiceMicrophone", "kTCCServiceFocusStatus",
                                  "kTCCServiceLiverpool"])


class InheritanceFlagTests(unittest.TestCase):
    """Lesson 2: whoever holds a high-risk grant passes it to what it runs."""

    def flags(self, **kw):
        return check_user.rows_to_grants([row(**kw)], "system", FakeSigner(), {})[0].flags

    def test_terminal_with_fda(self):
        self.assertIn(check_user.FLAG_TERMINAL, self.flags(
            service="kTCCServiceSystemPolicyAllFiles", client="com.apple.Terminal"))

    def test_iterm_with_accessibility(self):
        self.assertIn(check_user.FLAG_TERMINAL, self.flags(
            service="kTCCServiceAccessibility", client="com.googlecode.iterm2"))

    def test_terminal_medium_risk_not_flagged(self):
        self.assertEqual(self.flags(service="kTCCServiceCamera", client="com.apple.Terminal"), [])

    def test_terminal_denied_not_flagged(self):
        self.assertEqual(self.flags(service="kTCCServiceSystemPolicyAllFiles",
                                    client="com.apple.Terminal", auth_value=0), [])

    def test_interpreter_path(self):
        self.assertIn(check_user.FLAG_INTERPRETER, self.flags(
            service="kTCCServiceAccessibility", client="/usr/bin/python3", client_type=1))

    def test_versioned_interpreter(self):
        self.assertIn(check_user.FLAG_INTERPRETER, self.flags(
            service="kTCCServiceSystemPolicyAllFiles", client="/opt/x/bin/python3.11",
            client_type=1))

    def test_similar_name_not_interpreter(self):
        self.assertEqual(self.flags(service="kTCCServiceAccessibility",
                                    client="/usr/local/bin/pythonista", client_type=1), [])

    def test_newline_suffix_is_not_an_interpreter(self):
        self.assertEqual(self.flags(service="kTCCServiceAccessibility",
                                    client="/tmp/x/bash\n", client_type=1),
                         [check_user.FLAG_TEMP_DIR])

    def test_interpreter_name_as_bundle_id_not_flagged(self):
        # Only a path client is a program file; a bundle ID "bash" is just a name.
        self.assertNotIn(check_user.FLAG_INTERPRETER, self.flags(
            service="kTCCServiceAccessibility", client="bash", client_type=0))

    def test_remote_login(self):
        self.assertIn(check_user.FLAG_REMOTE_LOGIN, self.flags(
            service="kTCCServiceSystemPolicyAllFiles",
            client="/usr/libexec/sshd-keygen-wrapper", client_type=1))

    # --- Lesson 2 review ---

    def test_python_app_bundles(self):
        # com.apple.python3 confirmed on this Mac (CLT Python.app);
        # org.python.python is python.org/Homebrew framework Python.
        for bundle in ("com.apple.python3", "org.python.python"):
            self.assertIn(check_user.FLAG_INTERPRETER, self.flags(
                service="kTCCServiceAccessibility", client=bundle), bundle)

    def test_more_interpreters(self):
        for name in ("python3.13t", "pythonw", "ruby3.3", "csh", "tcsh", "fish",
                     "pwsh", "lua5.4"):
            self.assertIn(check_user.FLAG_INTERPRETER, self.flags(
                service="kTCCServiceSystemPolicyAllFiles", client="/opt/bin/" + name,
                client_type=1), name)

    def test_interpreter_medium_risk_not_flagged(self):
        self.assertEqual(self.flags(service="kTCCServiceCamera",
                                    client="/usr/bin/python3", client_type=1), [])

    def test_remote_login_medium_risk_not_flagged(self):
        self.assertEqual(self.flags(service="kTCCServiceSystemPolicyDownloadsFolder",
                                    client="/usr/libexec/sshd-keygen-wrapper",
                                    client_type=1), [])

    def test_vscode_counts_as_terminal(self):
        self.assertIn(check_user.FLAG_TERMINAL, self.flags(
            service="kTCCServiceSystemPolicyAllFiles", client="com.microsoft.VSCode"))

    def test_terminal_stored_as_path(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = os.path.join(tmp.name, "kitty.app")
        os.makedirs(os.path.join(app, "Contents", "MacOS"))
        with open(os.path.join(app, "Contents", "Info.plist"), "wb") as f:
            plistlib.dump({"CFBundleIdentifier": "net.kovidgoyal.kitty"}, f)
        for client in (app, os.path.join(app, "Contents", "MacOS", "kitty")):
            self.assertIn(check_user.FLAG_TERMINAL, self.flags(
                service="kTCCServiceAccessibility", client=client, client_type=1), client)

    def test_ordinary_app_with_fda_not_flagged(self):
        self.assertEqual(self.flags(service="kTCCServiceSystemPolicyAllFiles",
                                    client="com.example.backup"), [])


BLOB_DEV = b"\xfa\xde\x0c\x00dev"
BLOB_APPLE = b"\xfa\xde\x0c\x00apple"
BLOB_OTHER = b"\xfa\xde\x0c\x00other"
DEV_REQ = 'identifier "com.example.app" and anchor apple generic'
APPLE_REQ = 'identifier "com.apple.daemon" and anchor apple'
OTHER_REQ = 'cdhash H"00"'
BLOB_TARGET = b"\xfa\xde\x0c\x00target"
BLOB_FINDER = b"\xfa\xde\x0c\x00finder"
TARGET_REQ = 'identifier "com.example.target" and anchor apple generic'
FINDER_REQ = 'identifier "com.apple.finder" and anchor apple'
TARGET_APP = "/Applications/Target.app"


class ToolRunner:
    """Fakes csreq, codesign --verify and mdfind; records every call."""

    def __init__(self, verify=None, mdfind=""):
        self.decode = {BLOB_DEV: DEV_REQ, BLOB_APPLE: APPLE_REQ, BLOB_OTHER: OTHER_REQ,
                       BLOB_TARGET: TARGET_REQ, BLOB_FINDER: FINDER_REQ}
        self.verify = verify or {}      # (path, requirement) -> exit code
        self.mdfind = mdfind
        self.calls = []

    def __call__(self, args, input_bytes=None):
        self.calls.append(args[0])
        if args[0] == "csreq":
            return 0, self.decode[input_bytes] + "\n"
        if args[0] == "codesign":
            return self.verify.get((args[3], args[2][3:]), 0), ""
        if args[0] == "mdfind":
            return 0, self.mdfind
        raise AssertionError(args)


class RequirementTests(unittest.TestCase):
    """Lesson 3: each grant checked against its stored code requirement."""

    def grants(self, rows, runner, signer=None, index=None, nested_dirs=()):
        return check_user.rows_to_grants(
            rows, "user", signer or FakeSigner(),
            {"com.example.app": APP} if index is None else index, runner=runner,
            nested_dirs=nested_dirs)

    def test_matches(self):
        runner = ToolRunner()
        g = self.grants([row(csreq=BLOB_DEV)], runner)[0]
        self.assertEqual(g.requirement, DEV_REQ)
        self.assertEqual(g.requirement_check, "matches")
        self.assertEqual(g.flags, [])

    def test_mismatch_flagged(self):
        g = self.grants([row(csreq=BLOB_DEV)], ToolRunner(verify={(APP, DEV_REQ): 3}))[0]
        self.assertEqual(g.requirement_check, "does not match")
        self.assertEqual(g.flags, [check_user.FLAG_REQ_MISMATCH])

    def test_mismatch_denied_not_flagged(self):
        g = self.grants([row(csreq=BLOB_DEV, auth_value=0)],
                        ToolRunner(verify={(APP, DEV_REQ): 3}))[0]
        self.assertEqual(g.requirement_check, "does not match")
        self.assertEqual(g.flags, [])

    def test_no_requirement(self):
        runner = ToolRunner()
        g = self.grants([row(csreq=None)], runner)[0]
        self.assertEqual(g.requirement_check, "no requirement stored")
        self.assertEqual(runner.calls, [])

    def test_apple_component_not_orphan(self):
        runner = ToolRunner()
        g = self.grants([row(client="com.apple.daemon", csreq=BLOB_APPLE)], runner)[0]
        self.assertEqual(g.signature, "apple (system component)")
        self.assertEqual(g.requirement_check, "app not found")
        self.assertEqual(g.flags, [])
        self.assertNotIn("mdfind", runner.calls)

    def test_orphan_flagged(self):
        runner = ToolRunner(mdfind="")
        g = self.grants([row(client="com.example.gone", csreq=BLOB_DEV)], runner)[0]
        self.assertEqual(g.signature, "not found")
        self.assertEqual(g.requirement_check, "app not found")
        self.assertEqual(g.flags, [check_user.FLAG_ORPHAN])
        self.assertIn("mdfind", runner.calls)

    def test_orphan_flag_says_where_it_looked(self):
        self.assertIn("Spotlight", check_user.FLAG_ORPHAN)

    def test_orphan_denied_not_flagged(self):
        g = self.grants([row(client="com.example.gone", csreq=BLOB_DEV, auth_value=0)],
                        ToolRunner())[0]
        self.assertEqual(g.flags, [])

    def test_null_requirement_not_orphan(self):
        runner = ToolRunner()
        g = self.grants([row(client="com.example.gone", csreq=None)], runner)[0]
        self.assertEqual(g.signature, "not found")
        self.assertEqual(g.flags, [])
        self.assertEqual(runner.calls, [])

    def test_found_elsewhere_with_spotlight(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        elsewhere = os.path.join(tmp.name, "Gone.app")
        os.mkdir(elsewhere)
        signer = FakeSigner()
        g = self.grants([row(client="com.example.gone", csreq=BLOB_DEV)],
                        ToolRunner(mdfind=elsewhere + "\n"), signer=signer)[0]
        self.assertEqual(g.client_path, elsewhere)
        self.assertEqual(g.requirement_check, "matches")
        self.assertEqual(g.flags, [])
        self.assertEqual(signer.calls, [elsewhere])

    def test_missing_path_client_is_orphan(self):
        signer = FakeSigner({"/Users/alice/bin/tool": ("missing", "")})
        g = self.grants([row(client="/Users/alice/bin/tool", client_type=1, csreq=BLOB_OTHER)],
                        ToolRunner(), signer=signer)[0]
        self.assertEqual(g.requirement_check, "app not found")
        self.assertIn(check_user.FLAG_ORPHAN_PATH, g.flags)

    # --- Lesson 3 review ---

    def test_modified_app_flagged(self):
        class Broken(ToolRunner):
            def __call__(self, args, input_bytes=None):
                if args[0] == "codesign":
                    self.calls.append("codesign")
                    return 1, "X.app: main executable failed strict validation"
                return ToolRunner.__call__(self, args, input_bytes)
        g = self.grants([row(csreq=BLOB_DEV)], Broken())[0]
        self.assertEqual(g.requirement_check, "signature broken")
        self.assertEqual(g.flags, [check_user.FLAG_BROKEN])

    def test_relative_path_client_not_checked(self):
        runner = ToolRunner(verify={("python3", OTHER_REQ): 3})
        signer = FakeSigner({"python3": ("unknown", "")})
        g = self.grants([row(client="python3", client_type=1, csreq=BLOB_OTHER)],
                        runner, signer=signer)[0]
        self.assertEqual(g.requirement_check, "unknown")
        self.assertNotIn("codesign", runner.calls)
        self.assertNotIn(check_user.FLAG_REQ_MISMATCH, g.flags)

    def test_unknown_client_type_not_orphan(self):
        g = self.grants([row(client="x", client_type=2, csreq=BLOB_DEV)], ToolRunner())[0]
        self.assertEqual(g.flags, [])

    def test_missing_path_without_requirement_is_orphan(self):
        signer = FakeSigner({"/Users/alice/bin/tool": ("missing", "")})
        g = self.grants([row(client="/Users/alice/bin/tool", client_type=1, csreq=None)],
                        ToolRunner(), signer=signer)[0]
        self.assertEqual(g.flags, [check_user.FLAG_ORPHAN_PATH])

    def test_helper_inside_app_not_orphan(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = os.path.join(tmp.name, "Example.app")
        helper = os.path.join(app, "Contents", "Library", "LoginItems", "Helper.app")
        os.makedirs(os.path.join(helper, "Contents"))
        with open(os.path.join(helper, "Contents", "Info.plist"), "wb") as f:
            plistlib.dump({"CFBundleIdentifier": "com.example.helper"}, f)
        runner = ToolRunner(mdfind="")
        g = self.grants([row(client="com.example.helper", csreq=BLOB_DEV)], runner,
                        index={"com.example.app": app})[0]
        self.assertEqual(g.client_path, helper)
        self.assertEqual(g.flags, [])
        self.assertNotIn("mdfind", runner.calls)

    def test_spotlight_asked_once_per_bundle(self):
        runner = ToolRunner(mdfind="")
        self.grants([row(client="com.example.gone", csreq=BLOB_DEV),
                     row(client="com.example.gone", service="kTCCServiceMicrophone",
                         csreq=BLOB_DEV)], runner)
        self.assertEqual(runner.calls.count("mdfind"), 1)

    def test_mismatch_tries_other_copies(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        other = os.path.join(tmp.name, "Example.app")
        os.mkdir(other)
        runner = ToolRunner(verify={(APP, DEV_REQ): 3, (other, DEV_REQ): 0},
                            mdfind=APP + "\n" + other + "\n")
        g = self.grants([row(csreq=BLOB_DEV)], runner)[0]
        self.assertEqual(g.client_path, other)
        self.assertEqual(g.requirement_check, "matches")
        self.assertEqual(g.flags, [])

    def test_decoded_once_and_checked_once(self):
        runner = ToolRunner()
        self.grants([row(csreq=BLOB_DEV), row(service="kTCCServiceMicrophone", csreq=BLOB_DEV)],
                    runner)
        self.assertEqual(runner.calls.count("csreq"), 1)
        self.assertEqual(runner.calls.count("codesign"), 1)

    def test_same_app_different_requirements_checked_separately(self):
        runner = ToolRunner(verify={(APP, OTHER_REQ): 3})
        gs = self.grants([row(csreq=BLOB_DEV),
                          row(service="kTCCServiceMicrophone", csreq=BLOB_OTHER)], runner)
        self.assertEqual(sorted(g.requirement_check for g in gs),
                         ["does not match", "matches"])


class UserSectionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        self.db_dir = os.path.join(self.home, "Library", "Application Support", "com.apple.TCC")
        os.makedirs(self.db_dir)

    def section(self, **kw):
        return check_user.user_section(self.home, signer=FakeSigner(), app_dirs=[], **kw)

    def test_reads_home_database(self):
        make_db(os.path.join(self.db_dir, "TCC.db"),
                [{"service": "kTCCServiceCamera", "client": "com.example.app"}])
        s = self.section()
        self.assertEqual(s.key, "user")
        self.assertIn("user database", s.title)
        self.assertIn("Windows", s.explanation)
        self.assertEqual(s.skipped, "")
        self.assertEqual([g.client for g in s.grants], ["com.example.app"])

    def test_missing_database_skipped(self):
        s = self.section()
        self.assertEqual(s.grants, [])
        self.assertIn("not found", s.skipped)

    def test_allowed_only(self):
        make_db(os.path.join(self.db_dir, "TCC.db"), [
            {"service": "kTCCServiceCamera", "client": "a", "auth_value": 2},
            {"service": "kTCCServiceCamera", "client": "b", "auth_value": 0}])
        self.assertEqual([g.client for g in self.section(allowed_only=True).grants], ["a"])
        self.assertEqual(len(self.section().grants), 2)




def automation(**kw):
    """An allowed Automation row: com.example.app controls com.example.target."""
    base = dict(service="kTCCServiceAppleEvents", csreq=BLOB_DEV,
                indirect_object_identifier="com.example.target",
                indirect_object_identifier_type=0,
                indirect_object_code_identity=BLOB_TARGET)
    base.update(kw)
    return row(**base)


class AutomationTargetTests(unittest.TestCase):
    """Lesson 4: the controlled app is found and checked like the client."""

    INDEX = {"com.example.app": APP, "com.example.target": TARGET_APP}

    def grants(self, rows, runner, index=None):
        return check_user.rows_to_grants(
            rows, "user", FakeSigner(), self.INDEX if index is None else index,
            runner=runner, nested_dirs=())

    def test_target_found_and_matches(self):
        g = self.grants([automation()], ToolRunner())[0]
        self.assertEqual(g.target, "com.example.target")
        self.assertEqual(g.target_path, TARGET_APP)
        self.assertEqual(g.target_requirement, TARGET_REQ)
        self.assertEqual(g.target_check, "matches")
        self.assertNotIn(check_user.FLAG_TARGET_MISMATCH, g.flags)

    def test_target_mismatch_flagged(self):
        g = self.grants([automation()],
                        ToolRunner(verify={(TARGET_APP, TARGET_REQ): 3}))[0]
        self.assertEqual(g.target_check, "does not match")
        self.assertIn(check_user.FLAG_TARGET_MISMATCH, g.flags)
        # The controlling app still matches its own requirement.
        self.assertEqual(g.requirement_check, "matches")
        self.assertNotIn(check_user.FLAG_REQ_MISMATCH, g.flags)

    def test_target_mismatch_denied_not_flagged(self):
        g = self.grants([automation(auth_value=0)],
                        ToolRunner(verify={(TARGET_APP, TARGET_REQ): 3}))[0]
        self.assertEqual(g.target_check, "does not match")
        self.assertEqual(g.flags, [])

    def test_target_mismatch_tries_other_copies(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        other = os.path.join(tmp.name, "Target.app")
        os.mkdir(other)
        runner = ToolRunner(verify={(TARGET_APP, TARGET_REQ): 3, (other, TARGET_REQ): 0},
                            mdfind=TARGET_APP + "\n" + other + "\n")
        g = self.grants([automation()], runner)[0]
        self.assertEqual(g.target_path, other)
        self.assertEqual(g.target_check, "matches")
        self.assertNotIn(check_user.FLAG_TARGET_MISMATCH, g.flags)

    def test_apple_target_not_on_disk(self):
        runner = ToolRunner(mdfind="")
        g = self.grants([automation(indirect_object_identifier="com.apple.finder",
                                    indirect_object_code_identity=BLOB_FINDER)], runner)[0]
        self.assertEqual(g.target_requirement, FINDER_REQ)
        self.assertEqual(g.target_path, "")
        self.assertEqual(g.target_check, "app not found")
        self.assertNotIn("mdfind", runner.calls)
        self.assertNotIn(check_user.FLAG_TARGET_MISMATCH, g.flags)

    def test_apple_target_on_disk_checked(self):
        finder = "/System/Library/CoreServices/Finder.app"
        index = dict(self.INDEX, **{"com.apple.finder": finder})
        g = self.grants([automation(indirect_object_identifier="com.apple.finder",
                                    indirect_object_code_identity=BLOB_FINDER)],
                        ToolRunner(), index=index)[0]
        self.assertEqual(g.target_path, finder)
        self.assertEqual(g.target_check, "matches")

    def test_missing_target_found_with_spotlight(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        elsewhere = os.path.join(tmp.name, "Target.app")
        os.mkdir(elsewhere)
        g = self.grants([automation()], ToolRunner(mdfind=elsewhere + "\n"),
                        index={"com.example.app": APP})[0]
        self.assertEqual(g.target_path, elsewhere)
        self.assertEqual(g.target_check, "matches")

    def test_missing_target_reported_not_flagged(self):
        # A grant to control an app that's gone can't be used: report, don't flag.
        g = self.grants([automation()], ToolRunner(mdfind=""),
                        index={"com.example.app": APP})[0]
        self.assertEqual(g.target_check, "app not found")
        self.assertEqual([f for f in g.flags if "target" in f or "controlled" in f], [])

    def test_target_without_requirement(self):
        g = self.grants([automation(indirect_object_code_identity=None)], ToolRunner())[0]
        self.assertEqual(g.target_path, TARGET_APP)
        self.assertEqual(g.target_check, "no requirement stored")

    def test_target_type_not_bundle_id_left_alone(self):
        runner = ToolRunner()
        g = self.grants([automation(csreq=None, indirect_object_identifier_type=3)], runner)[0]
        self.assertEqual(g.target, "com.example.target")
        self.assertEqual(g.target_path, "")
        self.assertEqual(g.target_check, "unknown")
        self.assertEqual(runner.calls, [])

    def test_file_provider_object_not_treated_as_app(self):
        runner = ToolRunner()
        g = self.grants([row(service="kTCCServiceFileProviderDomain",
                             indirect_object_identifier="com.example.target",
                             indirect_object_identifier_type=3,
                             indirect_object_code_identity=BLOB_TARGET)], runner)[0]
        self.assertEqual(g.target, "com.example.target")
        self.assertEqual(g.target_path, "")
        self.assertEqual(g.target_requirement, "")
        self.assertEqual(g.target_check, "")
        self.assertEqual(runner.calls, [])

    def test_unused_target_untouched(self):
        g = self.grants([automation(indirect_object_identifier="UNUSED",
                                    indirect_object_code_identity=None)], ToolRunner())[0]
        self.assertEqual((g.target, g.target_path, g.target_check), ("", "", ""))

    def test_requirements_decoded_once_across_rows(self):
        runner = ToolRunner()
        self.grants([automation(), automation(client="com.example.other")], runner)
        self.assertEqual(runner.calls.count("csreq"), 2)      # BLOB_DEV, BLOB_TARGET

    def test_client_and_target_same_app_checked_separately(self):
        # An app controlling itself: same path, two different requirements.
        runner = ToolRunner(verify={(APP, TARGET_REQ): 3})
        g = self.grants([automation(indirect_object_identifier="com.example.app")], runner)[0]
        self.assertEqual(g.requirement_check, "matches")
        self.assertEqual(g.target_check, "does not match")


class AutomationRiskAndFlagTests(unittest.TestCase):
    """Lesson 4: rated and flagged by what the grant controls."""

    def grant(self, target, **kw):
        index = {"com.example.app": APP, target: "/Applications/Target.app"}
        return check_user.rows_to_grants(
            [automation(indirect_object_identifier=target, **kw)], "user", FakeSigner(),
            index, runner=ToolRunner(), nested_dirs=())[0]

    def test_controls_terminal(self):
        g = self.grant("com.apple.Terminal")
        self.assertEqual(g.risk, "high")
        self.assertIn(check_user.FLAG_AUTOMATES_TERMINAL, g.flags)

    def test_controls_other_terminal_app(self):
        self.assertIn(check_user.FLAG_AUTOMATES_TERMINAL,
                      self.grant("com.googlecode.iterm2").flags)

    def test_controls_system_events(self):
        g = self.grant("com.apple.systemevents")
        self.assertEqual(g.risk, "high")
        self.assertIn(check_user.FLAG_AUTOMATES_SYSTEM_EVENTS, g.flags)

    def test_controls_finder(self):
        g = self.grant("com.apple.finder")
        self.assertEqual(g.risk, "high")
        self.assertIn(check_user.FLAG_AUTOMATES_FINDER, g.flags)

    def test_controls_shortcuts(self):
        for target in ("com.apple.shortcuts", "com.apple.shortcuts.events"):
            g = self.grant(target)
            self.assertEqual(g.risk, "high")
            self.assertIn(check_user.FLAG_AUTOMATES_SHORTCUTS, g.flags, target)

    def test_ordinary_target_medium_and_unflagged(self):
        g = self.grant("com.apple.Notes")
        self.assertEqual(g.risk, "medium")
        self.assertEqual(g.flags, [])

    def test_terminal_controlling_notes_no_inheritance_flag(self):
        # Medium risk now, so a terminal holding it isn't flagged for inheritance.
        g = self.grant("com.apple.Notes", client="com.apple.Terminal")
        self.assertEqual(g.risk, "medium")
        self.assertNotIn(check_user.FLAG_TERMINAL, g.flags)

    def test_terminal_controlling_finder_gets_both(self):
        g = self.grant("com.apple.finder", client="com.apple.Terminal")
        self.assertIn(check_user.FLAG_TERMINAL, g.flags)
        self.assertIn(check_user.FLAG_AUTOMATES_FINDER, g.flags)

    def test_denied_not_flagged(self):
        g = self.grant("com.apple.Terminal", auth_value=0)
        self.assertEqual(g.risk, "high")
        self.assertEqual(g.flags, [])

    def test_unknown_target_type_stays_high(self):
        # Can't tell what it controls: don't hide it.
        g = self.grant("com.apple.Notes", indirect_object_identifier_type=3)
        self.assertEqual(g.risk, "high")

    def test_no_target_stays_high(self):
        g = self.grant("UNUSED")
        self.assertEqual(g.risk, "high")

    def test_flag_wording(self):
        self.assertIn("Full Disk Access", check_user.FLAG_AUTOMATES_TERMINAL)
        self.assertIn("login items", check_user.FLAG_AUTOMATES_SYSTEM_EVENTS)
        self.assertIn("Accessibility", check_user.FLAG_AUTOMATES_SYSTEM_EVENTS)

    # --- Lesson 4 review ---

    def test_broken_target_flagged(self):
        class Broken(ToolRunner):
            def __call__(self, args, input_bytes=None):
                if args[0] == "codesign" and args[3] == TARGET_APP:
                    self.calls.append("codesign")
                    return 1, "Target.app: a sealed resource is missing or invalid"
                return ToolRunner.__call__(self, args, input_bytes)
        g = check_user.rows_to_grants([automation()], "user", FakeSigner(),
                                      AutomationTargetTests.INDEX, runner=Broken(),
                                      nested_dirs=())[0]
        self.assertEqual(g.target_check, "signature broken")
        self.assertIn(check_user.FLAG_TARGET_BROKEN, g.flags)
        self.assertNotIn(check_user.FLAG_BROKEN, g.flags)   # the client is fine


FDA = "kTCCServiceSystemPolicyAllFiles"
DYLD = "com.apple.security.cs.allow-dyld-environment-variables"
NO_LV = "com.apple.security.cs.disable-library-validation"
TASK = "com.apple.security.get-task-allow"
JIT = "com.apple.security.cs.allow-jit"
CODE_APP = "/Applications/Code.app"


class FakeTraits:
    def __init__(self, by_path=None, default=None):
        self.by_path = by_path or {}
        self.default = default or CodeTraits(runtime=True, entitlements=frozenset())
        self.calls = []

    def __call__(self, path):
        self.calls.append(path)
        return self.by_path.get(path, self.default)


class FakeElectron:
    """(is it Electron, its fuses) per outer app path."""

    def __init__(self, by_app=None):
        self.by_app = by_app or {}
        self.calls = []

    def __call__(self, app):
        self.calls.append(app)
        return self.by_app.get(app, (False, None))


def fuses(run_as_node=False, inspect=False, node_options=False):
    return electron.Fuses(run_as_node=run_as_node, node_options=node_options,
                          node_cli_inspect=inspect)


class BorrowableTests(unittest.TestCase):
    """Lesson 5: high-risk grants held by apps that let other code in."""

    def grants(self, rows, traits=None, electron_info=None, signer=None, index=None):
        self.traits = traits or FakeTraits()
        self.electron = electron_info or FakeElectron()
        return check_user.rows_to_grants(
            rows, "user", signer or FakeSigner(),
            {"com.example.app": APP} if index is None else index,
            traits=self.traits, electron_info=self.electron)

    def one(self, traits=None, electron_info=None, signer=None, index=None, **kw):
        kw.setdefault("service", FDA)
        return self.grants([row(**kw)], traits, electron_info, signer, index)[0]

    def test_no_hardened_runtime_flagged(self):
        g = self.one(FakeTraits(default=CodeTraits(runtime=False, entitlements=frozenset())))
        self.assertIn(check_user.FLAG_NO_RUNTIME, g.flags)
        self.assertIs(g.runtime, False)

    def test_hardened_runtime_not_flagged(self):
        g = self.one()
        self.assertEqual(g.flags, [])
        self.assertIs(g.runtime, True)

    def test_unknown_runtime_not_flagged(self):
        g = self.one(FakeTraits(default=CodeTraits()))
        self.assertEqual(g.flags, [])
        self.assertIsNone(g.runtime)

    def test_apple_signed_never_checked(self):
        g = self.one(signer=FakeSigner({APP: ("apple", "Software Signing")}))
        self.assertEqual(self.traits.calls, [])
        self.assertEqual(self.electron.calls, [])
        self.assertNotIn(check_user.FLAG_NO_RUNTIME, g.flags)
        self.assertIsNone(g.runtime)

    def test_client_not_on_disk_not_checked(self):
        self.one(client="com.example.gone")
        self.assertEqual(self.traits.calls, [])

    def test_adhoc_without_runtime_gets_both(self):
        g = self.one(FakeTraits(default=CodeTraits(runtime=False, entitlements=frozenset())),
                     signer=FakeSigner({APP: ("adhoc", "")}))
        self.assertIn(check_user.FLAG_ADHOC, g.flags)
        self.assertIn(check_user.FLAG_NO_RUNTIME, g.flags)

    def test_unsigned_has_no_runtime_line_so_no_extra_flag(self):
        g = self.one(FakeTraits(default=CodeTraits()),
                     signer=FakeSigner({APP: ("unsigned", "")}))
        self.assertEqual(g.flags, [check_user.FLAG_UNSIGNED])

    def test_risky_entitlements_flagged(self):
        for ent, flag in ((DYLD, check_user.FLAG_DYLD_ENV),
                          (NO_LV, check_user.FLAG_NO_LIB_VALIDATION),
                          (TASK, check_user.FLAG_DEBUGGABLE)):
            g = self.one(FakeTraits(default=CodeTraits(runtime=True,
                                                       entitlements=frozenset([ent]))))
            self.assertEqual(g.flags, [flag], ent)

    def test_allow_jit_alone_not_flagged_but_shown(self):
        g = self.one(FakeTraits(default=CodeTraits(
            runtime=True, entitlements=frozenset([JIT, "com.apple.security.device.camera"]))))
        self.assertEqual(g.flags, [])
        self.assertEqual(g.entitlements, ["allow-jit"])

    def test_entitlements_shown_short_and_sorted(self):
        g = self.one(FakeTraits(default=CodeTraits(
            runtime=True, entitlements=frozenset([TASK, JIT, DYLD]))))
        self.assertEqual(g.entitlements,
                         ["allow-dyld-environment-variables", "allow-jit", "get-task-allow"])

    def test_unknown_entitlements_not_flagged(self):
        g = self.one(FakeTraits(default=CodeTraits(runtime=True, entitlements=None)))
        self.assertEqual(g.flags, [])

    def test_medium_risk_not_checked(self):
        g = self.one(service="kTCCServiceCamera")
        self.assertEqual(self.traits.calls, [])
        self.assertEqual(self.electron.calls, [])
        self.assertIsNone(g.runtime)

    def test_denied_not_checked(self):
        g = self.one(auth_value=0)
        self.assertEqual(self.traits.calls, [])
        self.assertEqual(g.flags, [])

    def test_checked_once_per_path(self):
        self.grants([row(service=FDA), row(service="kTCCServiceAccessibility")])
        self.assertEqual(self.traits.calls, [APP])
        self.assertEqual(self.electron.calls, [APP])

    def test_low_risk_automation_target_still_high_client(self):
        # Automation of an ordinary app is medium: not checked.
        self.one(service="kTCCServiceAppleEvents",
                 indirect_object_identifier="com.example.notes",
                 indirect_object_identifier_type=0)
        self.assertEqual(self.traits.calls, [])

    # Electron

    def electron_grant(self, info, **kw):
        kw.setdefault("client", "com.microsoft.code")
        return self.one(electron_info=FakeElectron({CODE_APP: info}),
                        index={"com.microsoft.code": CODE_APP}, **kw)

    def test_run_as_node_flagged(self):
        g = self.electron_grant((True, fuses(run_as_node=True)))
        self.assertEqual(g.flags, [check_user.FLAG_ELECTRON_NODE])
        self.assertEqual(g.electron, {"run_as_node": True, "node_options": False,
                                      "node_cli_inspect": False})

    def test_inspect_flagged(self):
        g = self.electron_grant((True, fuses(inspect=True)))
        self.assertEqual(g.flags, [check_user.FLAG_ELECTRON_INSPECT])

    def test_both_on_both_flagged(self):
        g = self.electron_grant((True, fuses(run_as_node=True, inspect=True)))
        self.assertEqual(g.flags, [check_user.FLAG_ELECTRON_NODE,
                                   check_user.FLAG_ELECTRON_INSPECT])

    def test_node_options_alone_not_flagged(self):
        # Packaged Electron apps ignore all but two harmless NODE_OPTIONS.
        g = self.electron_grant((True, fuses(node_options=True)))
        self.assertEqual(g.flags, [])

    def test_fuses_off_not_flagged(self):
        self.assertEqual(self.electron_grant((True, fuses())).flags, [])

    def test_unreadable_fuses_get_a_soft_hint(self):
        g = self.electron_grant((True, None))
        self.assertEqual(g.flags, [check_user.FLAG_ELECTRON_UNKNOWN])
        self.assertEqual(g.electron, {"run_as_node": None, "node_options": None,
                                      "node_cli_inspect": None})

    def test_one_unknown_fuse_gets_the_soft_hint(self):
        g = self.electron_grant((True, fuses(inspect=None)))
        self.assertEqual(g.flags, [check_user.FLAG_ELECTRON_UNKNOWN])

    def test_a_definite_flag_replaces_the_hint(self):
        g = self.electron_grant((True, fuses(run_as_node=True, inspect=None)))
        self.assertEqual(g.flags, [check_user.FLAG_ELECTRON_NODE])

    def test_not_electron(self):
        g = self.electron_grant((False, None))
        self.assertEqual(g.flags, [])
        self.assertEqual(g.electron, {})

    def test_path_client_inside_an_app_checks_the_outer_app(self):
        binary = CODE_APP + "/Contents/MacOS/Electron"
        info = FakeElectron({CODE_APP: (True, fuses(run_as_node=True))})
        g = self.grants([row(service=FDA, client=binary, client_type=1)],
                        electron_info=info, index={})[0]
        self.assertEqual(info.calls, [CODE_APP])
        self.assertIn(check_user.FLAG_ELECTRON_NODE, g.flags)

    def test_plain_program_not_checked_for_electron(self):
        g = self.grants([row(service=FDA, client="/usr/local/bin/tool", client_type=1)],
                        index={})[0]
        self.assertEqual(self.electron.calls, [])
        self.assertEqual(g.electron, {})


class DefaultTraitsTests(unittest.TestCase):
    def test_default_uses_the_runner(self):
        # Without a traits argument, code_traits gets rows_to_grants' runner.
        seen = []
        check_user.code_traits = lambda path, runner=None: seen.append((path, runner)) \
            or CodeTraits()
        try:
            def runner(args, input_bytes=None):
                return 0, ""
            check_user.rows_to_grants([row(service=FDA)], "user", FakeSigner(),
                                      {"com.example.app": APP}, runner=runner,
                                      electron_info=FakeElectron())
        finally:
            check_user.code_traits = lambda path, runner=None: CodeTraits()
        self.assertEqual(seen, [(APP, runner)])


class RedirectNoteTests(unittest.TestCase):
    """Lesson 5: a symlinked or mounted TCC folder means a different database."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name

    def test_notes_reach_the_section_even_when_skipped(self):
        real = os.path.join(self.home, "elsewhere")
        os.makedirs(real)
        os.makedirs(os.path.join(self.home, "Library", "Application Support"))
        os.symlink(real, os.path.join(self.home, "Library", "Application Support",
                                      "com.apple.TCC"))

        def reader(path):
            raise check_user.TCCDBError("not found: " + path)
        s = check_user.user_section(self.home, signer=FakeSigner(), app_dirs=[],
                                    reader=reader)
        self.assertTrue(s.skipped)
        self.assertEqual(len(s.notes), 1)
        self.assertIn("com.apple.TCC", s.notes[0])
        self.assertIn("symlink", s.notes[0])

    def test_no_notes_normally(self):
        os.makedirs(os.path.join(self.home, "Library", "Application Support",
                                 "com.apple.TCC"))
        s = check_user.user_section(self.home, signer=FakeSigner(), app_dirs=[],
                                    reader=lambda path: [])
        self.assertEqual(s.notes, [])


class ReviewFixTests(unittest.TestCase):
    """Lesson 5 review fixes."""

    def grants(self, rows, traits=None, signer=None):
        return check_user.rows_to_grants(
            rows, "user", signer or FakeSigner(), {"com.example.app": APP},
            traits=traits or FakeTraits(), electron_info=FakeElectron())

    def test_hidden_text_flagged_any_risk(self):
        signer = FakeSigner({APP: ("name has control characters", "")})
        for service in (FDA, "kTCCServiceCamera"):
            g = self.grants([row(service=service)], signer=signer)[0]
            self.assertEqual(g.flags, [check_user.FLAG_HIDDEN_TEXT], service)

    def test_hidden_text_denied_not_flagged(self):
        signer = FakeSigner({APP: ("name has control characters", "")})
        self.assertEqual(self.grants([row(service=FDA, auth_value=0)], signer=signer)[0].flags, [])

    def test_restrict_or_library_validation_blocks_dyld(self):
        for flags in (0x800, 0x2000):
            t = FakeTraits(default=CodeTraits(runtime=False, entitlements=frozenset(),
                                              code_flags=flags))
            g = self.grants([row(service=FDA)], traits=t)[0]
            self.assertNotIn(check_user.FLAG_NO_RUNTIME, g.flags, hex(flags))

    def test_no_runtime_without_those_flags_still_flagged(self):
        t = FakeTraits(default=CodeTraits(runtime=False, entitlements=frozenset(),
                                          code_flags=0x2))
        self.assertIn(check_user.FLAG_NO_RUNTIME, self.grants([row(service=FDA)], traits=t)[0].flags)

    def test_borrow_flags_name_the_condition(self):
        # From the lab: started from a terminal, the terminal is responsible,
        # so these only reach the app's grant when it's started on its own.
        for flag in (check_user.FLAG_NO_RUNTIME, check_user.FLAG_DYLD_ENV,
                     check_user.FLAG_ELECTRON_NODE, check_user.FLAG_ELECTRON_INSPECT):
            self.assertIn("launchd or open", flag)


if __name__ == "__main__":
    unittest.main()

import os
import subprocess
import tempfile
import unittest

import signing
from signing import check_signature

# Real output of `codesign -dv --verbose=2 /bin/sh` on macOS 15.
APPLE_OUTPUT = (
    "Identifier=com.apple.sh\n"
    "Authority=Software Signing\n"
    "Authority=Apple Code Signing Certification Authority\n"
    "Authority=Apple Root CA\n"
    "TeamIdentifier=not set\n"
)
DEV_ID = "Developer ID Application: Example Corp (ABCDE12345)"
DEVELOPER_OUTPUT = (
    "Identifier=com.example.agent\n"
    "Authority=" + DEV_ID + "\n"
    "Authority=Developer ID Certification Authority\n"
    "Authority=Apple Root CA\n"
    "TeamIdentifier=ABCDE12345\n"
)


class FakeRunner:
    """Stands in for `codesign`: returns canned output and records each call."""

    def __init__(self, returncode=0, output="", raises=None):
        self.returncode = returncode
        self.output = output
        self.raises = raises
        self.calls = []

    def __call__(self, args):
        self.calls.append(args)
        if self.raises is not None:
            raise self.raises
        return self.returncode, self.output


class CheckSignatureTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.binary = os.path.join(tmp.name, "prog")
        with open(self.binary, "wb") as f:
            f.write(b"\xcf\xfa\xed\xfe fake mach-o")
        self.script = os.path.join(tmp.name, "run.sh")
        with open(self.script, "wb") as f:
            f.write(b"#!/bin/sh\necho hi\n")
        self.missing = os.path.join(tmp.name, "gone")

    def test_none_is_missing(self):
        self.assertEqual(check_signature(None, FakeRunner()), ("missing", ""))

    def test_nonexistent_is_missing(self):
        runner = FakeRunner()
        self.assertEqual(check_signature(self.missing, runner), ("missing", ""))
        self.assertEqual(runner.calls, [])

    def test_relative_path_is_unknown(self):
        # A path-type TCC client is always absolute; a bare name must not be
        # resolved against whatever folder tccaudit happens to run in.
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(os.path.dirname(self.binary))
        runner = FakeRunner(output=APPLE_OUTPUT)
        self.assertEqual(check_signature("prog", runner), ("unknown", ""))
        self.assertEqual(runner.calls, [])

    def test_shebang_is_script(self):
        runner = FakeRunner(output=APPLE_OUTPUT)
        self.assertEqual(check_signature(self.script, runner), ("not-a-binary", ""))
        self.assertEqual(runner.calls, [])

    def test_runs_codesign_with_expected_arguments(self):
        runner = FakeRunner(output=APPLE_OUTPUT)
        check_signature(self.binary, runner)
        self.assertEqual(runner.calls, [["codesign", "-dv", "--verbose=2", self.binary]])

    def test_apple(self):
        result = check_signature(self.binary, FakeRunner(output=APPLE_OUTPUT))
        self.assertEqual(result, ("apple", "Software Signing"))

    def test_developer_id(self):
        result = check_signature(self.binary, FakeRunner(output=DEVELOPER_OUTPUT))
        self.assertEqual(result, ("developer", DEV_ID))

    def test_adhoc(self):
        runner = FakeRunner(output="Identifier=t\nSignature=adhoc\nTeamIdentifier=not set\n")
        self.assertEqual(check_signature(self.binary, runner), ("adhoc", ""))

    def test_unsigned(self):
        runner = FakeRunner(1, self.binary + ": code object is not signed at all\n")
        self.assertEqual(check_signature(self.binary, runner), ("unsigned", ""))

    def test_runner_oserror_is_unknown(self):
        runner = FakeRunner(raises=OSError("codesign not found"))
        self.assertEqual(check_signature(self.binary, runner), ("unknown", ""))

    def test_runner_timeout_is_unknown(self):
        runner = FakeRunner(raises=subprocess.TimeoutExpired("codesign", 10))
        self.assertEqual(check_signature(self.binary, runner), ("unknown", ""))

    def test_no_authority_is_unknown(self):
        runner = FakeRunner(1, "something unexpected\n")
        self.assertEqual(check_signature(self.binary, runner), ("unknown", ""))


class AppBundleTests(unittest.TestCase):
    """TCC clients are usually .app bundles: folders, not files."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app = os.path.join(tmp.name, "Example.app")
        os.makedirs(os.path.join(self.app, "Contents"))
        self.folder = os.path.join(tmp.name, "plain-folder")
        os.mkdir(self.folder)
        self.gone = os.path.join(tmp.name, "Gone.app")

    def test_app_bundle_is_checked(self):
        runner = FakeRunner(output=DEVELOPER_OUTPUT)
        self.assertEqual(check_signature(self.app, runner), ("developer", DEV_ID))
        self.assertEqual(runner.calls, [["codesign", "-dv", "--verbose=2", self.app]])

    def test_app_bundle_with_trailing_slash(self):
        runner = FakeRunner(output=APPLE_OUTPUT)
        self.assertEqual(check_signature(self.app + "/", runner)[0], "apple")

    def test_missing_app_is_missing(self):
        runner = FakeRunner(output=APPLE_OUTPUT)
        self.assertEqual(check_signature(self.gone, runner), ("missing", ""))
        self.assertEqual(runner.calls, [])

    def test_plain_directory_is_unknown(self):
        runner = FakeRunner(output=APPLE_OUTPUT)
        self.assertEqual(check_signature(self.folder, runner), ("unknown", ""))
        self.assertEqual(runner.calls, [])


class RunCommandTests(unittest.TestCase):
    def test_passes_stdin_bytes(self):
        code, output = signing.run_command(["/bin/cat"], input_bytes=b"\xfa\xde hi")
        self.assertEqual(code, 0)
        self.assertTrue(output.endswith(" hi"), output)

    def test_no_input_means_empty_stdin(self):
        # Must never wait for the keyboard.
        code, output = signing.run_command(["/bin/cat"])
        self.assertEqual((code, output), (0, ""))

    def test_tolerates_invalid_utf8_output(self):
        # \377 is never valid UTF-8; decoding must not raise.
        code, output = signing.run_command(["/bin/sh", "-c", "printf 'a\\377b' >&2"])
        self.assertEqual(code, 0)
        self.assertTrue(output.startswith("a") and output.endswith("b"), output)


class ConstantsTests(unittest.TestCase):
    def test_category_names(self):
        self.assertEqual(
            [signing.APPLE, signing.DEVELOPER, signing.ADHOC, signing.UNSIGNED,
             signing.MISSING, signing.SCRIPT, signing.UNKNOWN],
            ["apple", "developer", "adhoc", "unsigned",
             "missing", "not-a-binary", "unknown"],
        )


# Real shapes, from `codesign -dv --verbose=4` on this Mac (2026-12-05).
RUNTIME_DV = (
    "Executable=/Applications/Example.app/Contents/MacOS/Example\n"
    "Identifier=com.example.app\n"
    "Format=app bundle with Mach-O universal (x86_64 arm64)\n"
    "CodeDirectory v=20500 size=480 flags=0x10000(runtime) hashes=4+7 location=embedded\n"
    "Runtime Version=26.0.0\n"
    "Executable Segment flags=0x1\n"
)
NO_RUNTIME_DV = (
    "Executable=/Users/alice/tool\n"
    "CodeDirectory v=20400 size=456 flags=0x2(adhoc) hashes=8+2 location=embedded\n"
    "Signature=adhoc\n"
    "Executable Segment flags=0x1\n"
)
BOTH_DV = ("CodeDirectory v=20500 size=456 flags=0x10002(adhoc,runtime) "
           "hashes=8+2 location=embedded\n")
# codesign writes the plist to stdout and "Executable=" to stderr; the
# runner joins stdout + stderr.
ENTITLEMENTS_XML = (
    '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC '
    '"-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">'
    '<plist version="1.0"><dict>'
    '<key>com.apple.security.cs.allow-jit</key><true/>'
    '<key>com.apple.security.cs.disable-library-validation</key><true/>'
    '<key>com.apple.security.get-task-allow</key><false/>'
    '<key>com.apple.application-identifier</key><string>ABCDE12345.com.example.app</string>'
    '</dict></plist>'
    "Executable=/Applications/Example.app/Contents/MacOS/Example\n"
)
NO_ENTITLEMENTS = "Executable=/Users/alice/tool\n"


class ScriptedRunner:
    """Answers the two `codesign` commands code_traits runs."""

    def __init__(self, dv=(0, ""), ents=(0, ""), raises=None):
        self.dv = dv
        self.ents = ents
        self.raises = raises
        self.calls = []

    def __call__(self, args):
        self.calls.append(args)
        if self.raises is not None:
            raise self.raises
        return self.ents if "--entitlements" in args else self.dv


class CodeTraitsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app = os.path.join(tmp.name, "Example.app")
        os.makedirs(os.path.join(self.app, "Contents", "MacOS"))

    def traits(self, **kw):
        return signing.code_traits(self.app, ScriptedRunner(**kw))

    def test_runtime_on(self):
        self.assertIs(self.traits(dv=(0, RUNTIME_DV)).runtime, True)

    def test_runtime_off(self):
        self.assertIs(self.traits(dv=(0, NO_RUNTIME_DV)).runtime, False)

    def test_runtime_among_other_flags(self):
        self.assertIs(self.traits(dv=(0, BOTH_DV)).runtime, True)

    def test_segment_flags_line_is_not_the_code_flags(self):
        # Only the CodeDirectory line counts.
        out = "Executable Segment flags=0x10000\n"
        self.assertIsNone(self.traits(dv=(0, out)).runtime)

    def test_unparseable_flags_is_unknown(self):
        out = "CodeDirectory v=20500 size=480 flags=0xZZ(runtime) hashes=4+7\n"
        self.assertIsNone(self.traits(dv=(0, out)).runtime)

    def test_unsigned_is_unknown_not_false(self):
        out = "/Users/alice/tool: code object is not signed at all\n"
        self.assertIsNone(self.traits(dv=(1, out)).runtime)

    def test_entitlements_true_keys_only(self):
        t = self.traits(dv=(0, RUNTIME_DV), ents=(0, ENTITLEMENTS_XML))
        self.assertEqual(t.entitlements, frozenset([
            "com.apple.security.cs.allow-jit",
            "com.apple.security.cs.disable-library-validation"]))

    def test_no_entitlements_is_empty_not_unknown(self):
        t = self.traits(dv=(0, RUNTIME_DV), ents=(0, NO_ENTITLEMENTS))
        self.assertEqual(t.entitlements, frozenset())

    def test_entitlements_failure_is_unknown(self):
        out = "/Users/alice/tool: code object is not signed at all\n"
        self.assertIsNone(self.traits(ents=(1, out)).entitlements)

    def test_malformed_plist_is_unknown(self):
        bad = '<?xml version="1.0"?><plist version="1.0"><dict><key>x</key></plist>'
        self.assertIsNone(self.traits(ents=(0, bad)).entitlements)

    def test_plist_that_is_not_a_dict_is_unknown(self):
        arr = '<?xml version="1.0"?><plist version="1.0"><array/></plist>'
        self.assertIsNone(self.traits(ents=(0, arr)).entitlements)

    def test_entity_declarations_are_refused(self):
        evil = ('<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY x "yes">]>'
                '<plist version="1.0"><dict><key>&x;</key><true/></dict></plist>')
        self.assertIsNone(self.traits(ents=(0, evil)).entitlements)

    def test_runs_codesign_with_expected_arguments(self):
        runner = ScriptedRunner(dv=(0, RUNTIME_DV), ents=(0, NO_ENTITLEMENTS))
        signing.code_traits(self.app, runner)
        self.assertEqual(runner.calls, [
            ["codesign", "-dv", "--verbose=4", self.app],
            ["codesign", "-d", "--entitlements", "-", "--xml", self.app]])

    def test_runner_errors_are_unknown(self):
        for exc in (OSError("boom"), subprocess.TimeoutExpired("codesign", 10)):
            t = self.traits(raises=exc)
            self.assertIsNone(t.runtime)
            self.assertIsNone(t.entitlements)

    def test_missing_or_relative_path_runs_nothing(self):
        for path in (None, "Example.app", self.app + "-gone"):
            runner = ScriptedRunner()
            t = signing.code_traits(path, runner)
            self.assertEqual(runner.calls, [])
            self.assertIsNone(t.runtime)
            self.assertIsNone(t.entitlements)


class HiddenTextTests(unittest.TestCase):
    """Review fix: codesign prints the path, so a newline in it can forge
    output lines (Authority=Software Signing, flags=0x10000(runtime))."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name

    def make_file(self, folder):
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, "prog")
        with open(path, "wb") as f:
            f.write(b"\xcf\xfa\xed\xfe fake mach-o")
        return path

    def test_newline_in_path_refused_without_running_codesign(self):
        path = self.make_file(os.path.join(self.root, "Y\nAuthority=Software Signing\n"))
        runner = FakeRunner(output=APPLE_OUTPUT)
        self.assertEqual(check_signature(path, runner), (signing.HIDDEN_TEXT, ""))
        self.assertEqual(runner.calls, [])

    def test_other_invisible_characters_refused(self):
        for name in ("a\rb", "a\x1b[8mb", "a b", "a\x85b"):
            path = self.make_file(os.path.join(self.root, name))
            self.assertTrue(signing.has_hidden_text(path), repr(name))

    def test_ordinary_names_fine(self):
        path = self.make_file(os.path.join(self.root, "Visual Studio Code (1) – ünï"))
        self.assertFalse(signing.has_hidden_text(path))

    def bundle(self, executable, plist_name=None):
        app = os.path.join(self.root, "Example.app")
        macos = os.path.join(app, "Contents", "MacOS")
        os.makedirs(macos)
        with open(os.path.join(macos, executable), "wb") as f:
            f.write(b"x")
        import plistlib
        with open(os.path.join(app, "Contents", "Info.plist"), "wb") as f:
            plistlib.dump({"CFBundleExecutable": plist_name or executable}, f)
        return app

    def test_bundle_executable_name_checked(self):
        app = self.bundle("Ex\nCodeDirectory v=1 flags=0x10000(runtime) ")
        self.assertTrue(signing.has_hidden_text(app))

    def test_bundle_plist_executable_name_checked(self):
        app = self.bundle("Ex", plist_name="Ex\nAuthority=Software Signing")
        self.assertTrue(signing.has_hidden_text(app))

    def test_ordinary_bundle_fine(self):
        self.assertFalse(signing.has_hidden_text(self.bundle("Example")))

    def test_code_traits_refuses_too(self):
        app = self.bundle("Ex\nCodeDirectory v=1 flags=0x10000(runtime) ")
        runner = ScriptedRunner(dv=(0, RUNTIME_DV))
        t = signing.code_traits(app, runner)
        self.assertEqual(runner.calls, [])
        self.assertIsNone(t.runtime)
        self.assertIsNone(t.entitlements)

    def test_executable_line_never_parsed_for_entitlements(self):
        # Without a newline, the path stays on its one line, which is skipped.
        folder = "<plist><dict><key>com.apple.security.get-task-allow<"
        out = "Executable=/x/" + folder + "/key><true/></dict></plist>\n"
        t = signing.code_traits(self.root, ScriptedRunner(dv=(0, RUNTIME_DV), ents=(0, out)))
        self.assertEqual(t.entitlements, frozenset())

    def test_executable_line_never_parsed_for_flags(self):
        out = ("Executable=/x/CodeDirectory v=1 flags=0x10000(runtime) /y\n"
               "CodeDirectory v=20400 size=456 flags=0x2(adhoc) hashes=8+2\n")
        t = signing.code_traits(self.root, ScriptedRunner(dv=(0, out)))
        self.assertIs(t.runtime, False)


class CodeFlagsTests(unittest.TestCase):
    def test_code_flags_kept(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = "CodeDirectory v=20400 size=456 flags=0x2802(adhoc,restrict,library-validation) h\n"
        t = signing.code_traits(tmp.name, ScriptedRunner(dv=(0, out)))
        self.assertEqual(t.code_flags, 0x2802)
        self.assertIs(t.runtime, False)
        self.assertIsNone(signing.code_traits(tmp.name, ScriptedRunner()).code_flags)


if __name__ == "__main__":
    unittest.main()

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


if __name__ == "__main__":
    unittest.main()

import subprocess
import unittest

import csreq

BLOB = b"\xfa\xde\x0c\x00" + b"\x00\x00\x00\x30" + b"rest-of-blob"
APPLE_REQ = 'identifier "com.apple.calculator" and anchor apple'
DEV_REQ = ('identifier "com.example.app" and anchor apple generic and '
           'certificate leaf[subject.OU] = AB12CD34EF')


class FakeRunner:
    """Stands in for csreq/codesign: canned (code, output); records calls."""

    def __init__(self, code=0, output="", raises=None):
        self.code, self.output, self.raises = code, output, raises
        self.calls = []

    def __call__(self, args, input_bytes=None):
        self.calls.append((args, input_bytes))
        if self.raises is not None:
            raise self.raises
        return self.code, self.output


class DecodeTests(unittest.TestCase):
    def test_decodes_via_stdin(self):
        runner = FakeRunner(0, APPLE_REQ + "\n")
        self.assertEqual(csreq.decode(BLOB, runner), APPLE_REQ)
        self.assertEqual(runner.calls, [(["csreq", "-r", "-", "-t"], BLOB)])

    def test_empty_or_none_not_run(self):
        runner = FakeRunner(0, APPLE_REQ)
        for blob in (None, b"", "text", 42):
            self.assertEqual(csreq.decode(blob, runner), "")
        self.assertEqual(runner.calls, [])

    def test_wrong_magic_not_run(self):
        runner = FakeRunner(0, APPLE_REQ)
        self.assertEqual(csreq.decode(b"\x00\x01\x02\x03junk", runner), "")
        self.assertEqual(runner.calls, [])

    def test_failure_is_empty(self):
        self.assertEqual(csreq.decode(BLOB, FakeRunner(1, "invalid requirement")), "")

    def test_runner_errors_are_empty(self):
        for exc in (OSError("no csreq"), subprocess.TimeoutExpired("csreq", 10)):
            self.assertEqual(csreq.decode(BLOB, FakeRunner(raises=exc)), "")

    def test_memoryview_blob(self):
        # sqlite3 can hand back BLOBs as bytes; accept bytes-like too.
        runner = FakeRunner(0, APPLE_REQ)
        self.assertEqual(csreq.decode(memoryview(BLOB), runner), APPLE_REQ)
        self.assertEqual(runner.calls[0][1], BLOB)


class CheckTests(unittest.TestCase):
    def test_matches(self):
        runner = FakeRunner(0, "")
        self.assertEqual(csreq.check("/Applications/X.app", DEV_REQ, runner), csreq.MATCHES)
        self.assertEqual(runner.calls[0][0],
                         ["codesign", "--verify", "-R=" + DEV_REQ, "/Applications/X.app"])

    def test_does_not_match(self):
        out = "test-requirement: code failed to satisfy specified code requirement(s)"
        self.assertEqual(csreq.check("/A.app", DEV_REQ, FakeRunner(3, out)), csreq.MISMATCH)

    def test_other_failure_unknown(self):
        self.assertEqual(csreq.check("/A.app", DEV_REQ, FakeRunner(1, "something else went wrong")),
                         csreq.UNKNOWN)

    def test_runner_errors_unknown(self):
        for exc in (OSError("x"), subprocess.TimeoutExpired("codesign", 10)):
            self.assertEqual(csreq.check("/A.app", DEV_REQ, FakeRunner(raises=exc)), csreq.UNKNOWN)

    def test_modified_app_is_broken(self):
        # Confirmed on this Mac: one byte appended to an ad-hoc app's binary
        # makes codesign exit 1, not 3.
        out = "T.app: main executable failed strict validation"
        self.assertEqual(csreq.check("/A.app", DEV_REQ, FakeRunner(1, out)), csreq.BROKEN)
        out = "X.app: a sealed resource is missing or invalid"
        self.assertEqual(csreq.check("/A.app", DEV_REQ, FakeRunner(1, out)), csreq.BROKEN)

    def test_relative_path_not_checked(self):
        runner = FakeRunner(3, "")
        for path in ("python3", "-x", "bin/tool"):
            self.assertEqual(csreq.check(path, DEV_REQ, runner), csreq.UNKNOWN)
        self.assertEqual(runner.calls, [])

    def test_nul_in_path_is_unknown(self):
        self.assertEqual(csreq.check("/a\x00b", DEV_REQ, FakeRunner(raises=ValueError("nul"))),
                         csreq.UNKNOWN)

    def test_requirement_is_one_argument(self):
        # Requirement text comes from the database: never split or shell-parsed.
        hostile = 'identifier "x" ; rm -rf ~ $(id)'
        runner = FakeRunner(3, "")
        csreq.check("/A.app", hostile, runner)
        self.assertEqual(runner.calls[0][0][2], "-R=" + hostile)

    def test_no_requirement_not_run(self):
        runner = FakeRunner(0, "")
        self.assertEqual(csreq.check("/A.app", "", runner), csreq.NO_REQUIREMENT)
        self.assertEqual(runner.calls, [])


class IsAppleTests(unittest.TestCase):
    def test_apple(self):
        self.assertTrue(csreq.is_apple(APPLE_REQ))
        self.assertTrue(csreq.is_apple('anchor apple and identifier "com.apple.x"'))

    def test_developer_is_not_apple(self):
        self.assertFalse(csreq.is_apple(DEV_REQ))

    def test_adhoc_is_not_apple(self):
        self.assertFalse(csreq.is_apple('cdhash H"0123abcd"'))

    def test_apple_inside_a_string_is_not_apple(self):
        self.assertFalse(csreq.is_apple('identifier "anchor apple" and cdhash H"00"'))

    def test_empty(self):
        self.assertFalse(csreq.is_apple(""))


if __name__ == "__main__":
    unittest.main()

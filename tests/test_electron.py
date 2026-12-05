import os
import tempfile
import unittest

import electron
from electron import SENTINEL

# The fuse bytes after the sentinel in the apps installed on this Mac
# (2026-12-05): version 1, length 9, then one byte per fuse.
VSCODE_WIRE = b"\x01\x09" + b"101100011"     # RunAsNode on, inspect on
CLAUDE_WIRE = b"\x01\x09" + b"010011011"     # RunAsNode off, inspect off


def blob(*wires, pad=1000):
    """A fake framework binary: filler, then each sentinel + wire."""
    out = b"\xcf\xfa\xed\xfe" + b"x" * pad
    for wire in wires:
        out += SENTINEL + wire + b"y" * pad
    return out


class FakeApp:
    """An .app folder laid out like a real Electron app, symlinks included."""

    def __init__(self, root, contents=None, name="Example.app"):
        self.path = os.path.join(root, name)
        fw = os.path.join(self.path, "Contents", "Frameworks",
                          "Electron Framework.framework")
        os.makedirs(os.path.join(fw, "Versions", "A"))
        os.symlink("A", os.path.join(fw, "Versions", "Current"))
        self.binary = os.path.join(fw, "Versions", "A", "Electron Framework")
        if contents is not None:
            with open(self.binary, "wb") as f:
                f.write(contents)
        os.symlink(os.path.join("Versions", "Current", "Electron Framework"),
                   os.path.join(fw, "Electron Framework"))


class ElectronTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name

    def fuses(self, contents, **kw):
        # A fresh app each call: some tests read several layouts.
        self.count = getattr(self, "count", 0) + 1
        app = FakeApp(self.root, contents, name="App%d.app" % self.count)
        return electron.read_fuses(app.path, **kw)

    # is_electron

    def test_is_electron(self):
        app = FakeApp(self.root, b"")
        self.assertTrue(electron.is_electron(app.path))

    def test_plain_app_is_not_electron(self):
        plain = os.path.join(self.root, "Plain.app", "Contents", "MacOS")
        os.makedirs(plain)
        self.assertFalse(electron.is_electron(os.path.dirname(os.path.dirname(plain))))
        self.assertIsNone(electron.read_fuses(os.path.dirname(os.path.dirname(plain))))

    # reading the wire

    def test_vscode_layout(self):
        f = self.fuses(blob(VSCODE_WIRE))
        self.assertEqual((f.run_as_node, f.node_options, f.node_cli_inspect),
                         (True, True, True))

    def test_claude_layout(self):
        f = self.fuses(blob(CLAUDE_WIRE))
        self.assertEqual((f.run_as_node, f.node_options, f.node_cli_inspect),
                         (False, False, False))

    def test_removed_fuse_counts_as_off(self):
        f = self.fuses(blob(b"\x01\x04" + b"r1r0"))
        self.assertIs(f.run_as_node, False)
        self.assertIs(f.node_options, False)
        self.assertIs(f.node_cli_inspect, False)

    def test_unexpected_byte_is_unknown(self):
        f = self.fuses(blob(b"\x01\x04" + b"?100"))
        self.assertIsNone(f.run_as_node)
        self.assertIs(f.node_options, False)

    def test_fuse_beyond_the_wire_is_unknown(self):
        # An older Electron with a shorter wire has no inspect fuse.
        f = self.fuses(blob(b"\x01\x01" + b"0"))
        self.assertIs(f.run_as_node, False)
        self.assertIsNone(f.node_options)
        self.assertIsNone(f.node_cli_inspect)

    def test_universal_binary_slices_agree(self):
        f = self.fuses(blob(CLAUDE_WIRE, CLAUDE_WIRE))
        self.assertIs(f.run_as_node, False)

    def test_universal_binary_any_slice_on_is_on(self):
        f = self.fuses(blob(CLAUDE_WIRE, VSCODE_WIRE))
        self.assertIs(f.run_as_node, True)

    def test_slices_off_and_unknown_is_unknown(self):
        f = self.fuses(blob(CLAUDE_WIRE, b"\x01\x09" + b"?10011011"))
        self.assertIsNone(f.run_as_node)

    def test_sentinel_across_a_chunk_boundary(self):
        data = blob(VSCODE_WIRE, pad=10)
        start = data.index(SENTINEL)
        for chunk in (start + 5, start + 31, start + 33, 7):
            f = self.fuses(data, chunk_size=chunk)
            self.assertIs(f.run_as_node, True, "chunk size %d" % chunk)

    def test_same_sentinel_never_counted_twice(self):
        # A small chunk makes the overlap re-scan the same bytes.
        data = blob(VSCODE_WIRE, CLAUDE_WIRE, pad=3)
        f = self.fuses(data, chunk_size=40)
        self.assertIs(f.run_as_node, True)
        self.assertIs(f.node_options, True)

    # anything odd: unknown, never a guess

    def test_no_sentinel_is_unknown(self):
        self.assertIsNone(self.fuses(blob()))

    def test_more_than_two_sentinels_is_unknown(self):
        self.assertIsNone(self.fuses(blob(CLAUDE_WIRE, CLAUDE_WIRE, CLAUDE_WIRE)))

    def test_unknown_wire_version_is_unknown(self):
        self.assertIsNone(self.fuses(blob(b"\x02\x09" + b"101100011")))

    def test_truncated_after_sentinel_is_unknown(self):
        data = b"x" * 100 + SENTINEL + b"\x01\x09" + b"10"
        self.assertIsNone(self.fuses(data))

    def test_truncated_right_after_sentinel_is_unknown(self):
        self.assertIsNone(self.fuses(b"x" * 100 + SENTINEL))

    def test_too_big_is_unknown(self):
        self.assertIsNone(self.fuses(blob(VSCODE_WIRE), max_bytes=100))

    def test_missing_binary_is_unknown(self):
        self.assertIsNone(self.fuses(None))

    def test_framework_binary_that_is_a_folder_is_unknown(self):
        app = FakeApp(self.root, None)
        os.mkdir(app.binary)
        self.assertIsNone(electron.read_fuses(app.path))

    def test_symlink_out_of_the_app_is_not_followed(self):
        # A planted symlink could point at /dev/zero (an endless read) or at
        # someone else's file. Only files inside the app are read.
        outside = os.path.join(self.root, "elsewhere")
        with open(outside, "wb") as f:
            f.write(blob(VSCODE_WIRE))
        app = FakeApp(self.root, None)
        os.symlink(outside, app.binary)
        self.assertIsNone(electron.read_fuses(app.path))

    def test_symlink_to_a_device_is_not_followed(self):
        app = FakeApp(self.root, None)
        os.symlink("/dev/zero", app.binary)
        self.assertIsNone(electron.read_fuses(app.path))

    def test_relative_app_path_is_unknown(self):
        self.assertIsNone(electron.read_fuses("Example.app"))
        self.assertFalse(electron.is_electron("Example.app"))


if __name__ == "__main__":
    unittest.main()

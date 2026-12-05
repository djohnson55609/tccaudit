import json
import unittest

from finding import Grant, Section
from report import format_text, to_json


def grant(**kw):
    base = dict(database="user", service="kTCCServiceCamera", service_label="Camera",
                risk="medium", client="com.example.app", client_type="bundle id",
                allowed="allowed", reason="answered the prompt",
                last_modified="2026-01-02 03:04", client_path="/Applications/Example.app",
                signature="developer", signer="Developer ID Application: Example (AB12)")
    base.update(kw)
    return Grant(**base)


def section(grants, **kw):
    return Section(key="user", title="Your privacy grants (user database)",
                   explanation="What this is. Windows: privacy settings.",
                   grants=grants, **kw)


class FormatTextTests(unittest.TestCase):
    def test_heading_and_explanation(self):
        out = format_text([section([])])
        self.assertIn("== Your privacy grants (user database) ==", out)
        self.assertIn("Windows: privacy settings.", out)

    def test_brief_hides_explanation(self):
        self.assertNotIn("Windows", format_text([section([])], brief=True))

    def test_empty_and_skipped(self):
        self.assertIn("No grants found.", format_text([section([])]))
        out = format_text([section([], skipped="blocked: grant Full Disk Access")])
        self.assertIn("skipped: blocked: grant Full Disk Access", out)
        self.assertNotIn("No grants found.", out)

    def test_grant_fields_shown(self):
        out = format_text([section([grant(target="com.apple.finder")])])
        for text in ("Camera", "kTCCServiceCamera", "medium", "com.example.app",
                     "bundle id", "allowed", "answered the prompt", "2026-01-02 03:04",
                     "/Applications/Example.app", "Developer ID Application: Example (AB12)",
                     "com.apple.finder"):
            self.assertIn(text, out)

    def test_requirement_lines(self):
        out = format_text([section([grant(requirement='identifier "x" and anchor apple',
                                         requirement_check="matches")])])
        self.assertIn('    requirement: identifier "x" and anchor apple', out)
        self.assertIn("    check:     matches", out)

    def test_requirement_escaped(self):
        out = format_text([section([grant(requirement="x\x1b[8m")])])
        self.assertNotIn("\x1b", out)

    def test_automation_target_lines(self):
        out = format_text([section([grant(
            service="kTCCServiceAppleEvents", target="com.apple.finder",
            target_path="/System/Library/CoreServices/Finder.app",
            target_requirement='identifier "com.apple.finder" and anchor apple',
            target_check="matches")])])
        self.assertIn("    target:    com.apple.finder "
                      "(/System/Library/CoreServices/Finder.app)", out)
        self.assertIn('    target requirement: identifier "com.apple.finder" and anchor apple',
                      out)
        self.assertIn("    target check: matches", out)

    def test_automation_target_not_found(self):
        out = format_text([section([grant(service="kTCCServiceAppleEvents",
                                          target="com.example.gone",
                                          target_check="app not found")])])
        self.assertIn("    target:    com.example.gone\n", out)
        self.assertIn("    target check: app not found", out)

    def test_other_services_call_it_object(self):
        out = format_text([section([grant(service="kTCCServiceFileProviderDomain",
                                          target="com.example.domain")])])
        self.assertIn("    object:    com.example.domain", out)
        self.assertNotIn("target", out)

    def test_target_fields_escaped(self):
        out = format_text([section([grant(service="kTCCServiceAppleEvents",
                                          target="a\nb", target_path="/x\x1b[8m",
                                          target_requirement="r\x1b", target_check="matches")])])
        self.assertNotIn("\x1b", out)
        self.assertIn("a\\nb", out)

    def test_flags_prefixed(self):
        out = format_text([section([grant(flags=["ad-hoc signed client"])])])
        self.assertIn("    ! ad-hoc signed client", out)

    def test_error_shown(self):
        self.assertIn("error: bad row", format_text([section([grant(error="bad row")])]))

    def test_escapes_hostile_text(self):
        out = format_text([section([grant(client="evil\x1b[8mhidden\nforged line")])])
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\nforged line", out)
        self.assertIn("\\x1b[8m", out)

    def test_summary_counts(self):
        grants = [grant(), grant(flags=["x"]), grant(allowed="denied", flags=[])]
        out = format_text([section(grants)])
        self.assertIn("3 grants (2 allowed), 1 flagged. Flags are hints, not verdicts.", out)

    def test_summary_singular(self):
        self.assertIn("1 grant (1 allowed), 0 flagged.", format_text([section([grant()])]))


class JsonTests(unittest.TestCase):
    def test_round_trip(self):
        data = json.loads(to_json([section([grant()])]))
        self.assertEqual(data["sections"][0]["grants"][0]["client"], "com.example.app")
        self.assertEqual(data["sections"][0]["key"], "user")


if __name__ == "__main__":
    unittest.main()

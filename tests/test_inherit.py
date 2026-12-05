import unittest

import inherit
from finding import Grant, Section

TERMINAL = "/System/Applications/Utilities/Terminal.app"


def grant(service, label, risk="high", client="com.apple.Terminal",
          client_type="bundle id", client_path=TERMINAL, allowed="allowed", **kw):
    return Grant(database="user", service=service, service_label=label, risk=risk,
                 client=client, client_type=client_type, client_path=client_path,
                 allowed=allowed, **kw)


FDA = grant("kTCCServiceSystemPolicyAllFiles", "Full Disk Access")
FINDER = grant("kTCCServiceAppleEvents", "Automation (control another app)",
               target="com.apple.finder",
               target_path="/System/Library/CoreServices/Finder.app")
SYS_EVENTS = grant("kTCCServiceAppleEvents", "Automation (control another app)",
                   target="com.apple.systemevents")
DOCS = grant("kTCCServiceSystemPolicyDocumentsFolder", "Documents folder", risk="medium")


def sections(*groups):
    return [Section(key="s%d" % i, title="t", explanation="", grants=list(g))
            for i, g in enumerate(groups)]


class SummaryTests(unittest.TestCase):
    def test_terminal_everything_it_holds(self):
        # Across both databases, high before medium, then by name as in the
        # report; Automation grouped into one item.
        lines = inherit.summary(sections([FINDER, DOCS, SYS_EVENTS], [FDA]))
        self.assertEqual(lines, [
            "Anything you run in Terminal inherits: Automation of Finder, "
            "com.apple.systemevents; Full Disk Access; Documents folder"])

    def test_denied_left_out(self):
        denied = grant("kTCCServiceAccessibility", "Accessibility", allowed="denied")
        lines = inherit.summary(sections([FDA, denied]))
        self.assertEqual(lines, ["Anything you run in Terminal inherits: Full Disk Access"])

    def test_only_denied_means_no_line(self):
        denied = grant("kTCCServiceAccessibility", "Accessibility", allowed="denied")
        self.assertEqual(inherit.summary(sections([denied])), [])

    def test_ordinary_apps_left_out(self):
        app = grant("kTCCServiceSystemPolicyAllFiles", "Full Disk Access",
                    client="com.example.backup", client_path="/Applications/Backup.app")
        self.assertEqual(inherit.summary(sections([app])), [])

    def test_interpreter_by_path(self):
        py = grant("kTCCServiceAccessibility", "Accessibility",
                   client="/usr/bin/python3", client_type="path",
                   client_path="/usr/bin/python3")
        self.assertEqual(inherit.summary(sections([py])),
                         ["Anything python3 runs inherits: Accessibility"])

    def test_terminal_not_found_on_disk_uses_bundle_id(self):
        g = grant("kTCCServiceSystemPolicyAllFiles", "Full Disk Access",
                  client="com.googlecode.iterm2", client_path="")
        self.assertEqual(inherit.summary(sections([g])), [
            "Anything you run in com.googlecode.iterm2 inherits: Full Disk Access"])

    def test_one_line_per_client_in_first_seen_order(self):
        iterm = grant("kTCCServiceAccessibility", "Accessibility",
                      client="com.googlecode.iterm2",
                      client_path="/Applications/iTerm.app")
        lines = inherit.summary(sections([iterm, FDA]))
        self.assertEqual(lines, [
            "Anything you run in iTerm inherits: Accessibility",
            "Anything you run in Terminal inherits: Full Disk Access"])

    def test_same_grant_twice_listed_once(self):
        lines = inherit.summary(sections([FDA], [FDA]))
        self.assertEqual(lines, ["Anything you run in Terminal inherits: Full Disk Access"])

    def test_skipped_sections_are_fine(self):
        s = Section(key="user", title="t", explanation="", grants=[], skipped="blocked")
        self.assertEqual(inherit.summary([s]), [])


if __name__ == "__main__":
    unittest.main()

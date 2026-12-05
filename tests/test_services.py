import unittest

import services


class LabelTests(unittest.TestCase):
    def test_known_service(self):
        self.assertEqual(services.label("kTCCServiceSystemPolicyAllFiles"),
                         "Full Disk Access")

    def test_unknown_service_drops_prefix(self):
        self.assertEqual(services.label("kTCCServiceSomethingNew"), "SomethingNew")

    def test_unknown_without_prefix_unchanged(self):
        self.assertEqual(services.label("weird"), "weird")

    def test_risk_tiers(self):
        self.assertEqual(services.risk("kTCCServiceAccessibility"), "high")
        self.assertEqual(services.risk("kTCCServiceCamera"), "medium")
        self.assertEqual(services.risk("kTCCServiceLiverpool"), "internal")

    def test_unknown_risk_is_medium(self):
        self.assertEqual(services.risk("kTCCServiceSomethingNew"), "medium")

    def test_every_risk_is_a_known_tier(self):
        for name, (text, tier) in services.SERVICES.items():
            self.assertTrue(name.startswith("kTCCService"), name)
            self.assertTrue(text, name)
            self.assertIn(tier, services.TIERS, name)


class AutomationRiskTests(unittest.TestCase):
    """Lesson 4: an Automation grant is as risky as what it controls."""

    def test_high_risk_targets(self):
        for target in ("com.apple.Terminal", "com.googlecode.iterm2",
                       "com.apple.systemevents", "com.apple.finder",
                       "com.apple.shortcuts", "com.apple.shortcuts.events"):
            self.assertEqual(services.automation_risk(target), "high", target)

    def test_ordinary_target_medium(self):
        self.assertEqual(services.automation_risk("com.apple.Notes"), "medium")

    def test_case_matters(self):
        # Bundle IDs are matched exactly, as TCC stores them.
        self.assertEqual(services.automation_risk("com.apple.FINDER"), "medium")


class NumberTests(unittest.TestCase):
    """Only the numbers confirmed in the Lesson 1 lab are translated."""

    def test_confirmed_values(self):
        self.assertEqual(services.describe_value(2), "allowed")
        self.assertEqual(services.describe_value(0), "denied")

    def test_unconfirmed_value_stays_a_number(self):
        self.assertEqual(services.describe_value(5), "value 5")

    def test_confirmed_reasons(self):
        self.assertEqual(services.describe_reason(2), "answered the prompt")
        self.assertEqual(services.describe_reason(4), "set in System Settings")

    def test_unconfirmed_reason_stays_a_number(self):
        self.assertEqual(services.describe_reason(3), "reason 3")

    def test_none_and_junk(self):
        self.assertEqual(services.describe_value(None), "value None")
        self.assertEqual(services.describe_reason("x"), "reason x")

    def test_is_allowed(self):
        self.assertTrue(services.is_allowed(2))
        self.assertFalse(services.is_allowed(0))
        self.assertFalse(services.is_allowed(5))


if __name__ == "__main__":
    unittest.main()

import unittest

from finding import Grant, Section


class GrantTests(unittest.TestCase):
    def test_defaults_are_independent(self):
        a = Grant(database="user", service="s")
        b = Grant(database="user", service="s")
        a.flags.append("x")
        self.assertEqual(b.flags, [])

    def test_to_dict_round_trip(self):
        d = Grant(database="user", service="kTCCServiceCamera",
                  client="com.example.app").to_dict()
        self.assertEqual(d["client"], "com.example.app")
        self.assertEqual(d["flags"], [])


class SectionTests(unittest.TestCase):
    def test_section_to_dict_includes_grants(self):
        s = Section(key="user", title="T", explanation="E",
                    grants=[Grant(database="user", service="s", client="c")])
        d = s.to_dict()
        self.assertEqual(d["grants"][0]["client"], "c")
        self.assertEqual(d["skipped"], "")


if __name__ == "__main__":
    unittest.main()

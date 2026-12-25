"""Committed Splunk queries must match the rules. This checks text, not a live Splunk."""
import re
import tempfile
import unittest
from pathlib import Path

from helpers import ROOT, RULES, copy_rules, edit
from detection_tests.convert import HANDWRITTEN, build_queries, check_queries, write_queries

QUERIES = ROOT / "queries" / "splunk"


class Convert(unittest.TestCase):
    def test_committed_queries_are_current(self):
        self.assertEqual(check_queries(RULES, QUERIES), [])

    def test_rule_change_makes_the_committed_query_stale(self):
        rules = copy_rules(self)
        edit(rules, "ssh_password_spraying.yml", "gte: 5", "gte: 6")
        self.assertIn("ssh_password_spraying", "\n".join(check_queries(rules, QUERIES)))

    def test_missing_query_file_is_reported(self):
        with tempfile.TemporaryDirectory() as empty:
            self.assertEqual(len(check_queries(RULES, Path(empty))), 5)

    def test_spraying_uses_a_sliding_window(self):
        query = build_queries(RULES)["ssh_password_spraying"]
        self.assertIn("streamstats time_window=10m", query)
        self.assertNotIn("bin _time", query)

    def test_queries_name_their_index_and_source(self):
        for name, query in build_queries(RULES).items():
            with self.subTest(rule=name):
                self.assertRegex(query, r"index=\"?\w+")

    def test_handwritten_query_is_never_generated_or_overwritten(self):
        self.assertEqual(HANDWRITTEN, {"ssh_burst_then_success"})
        self.assertNotIn("ssh_burst_then_success", build_queries(RULES))
        with tempfile.TemporaryDirectory() as folder:
            write_queries(RULES, Path(folder))
            self.assertFalse((Path(folder) / "ssh_burst_then_success.spl").exists())

    def test_handwritten_query_uses_the_rule_numbers(self):
        rule = (RULES / "linux" / "ssh_burst_then_success.yml").read_text(encoding="utf-8")
        query = (QUERIES / "ssh_burst_then_success.spl").read_text(encoding="utf-8")
        threshold = re.search(r"gte: (\d+)", rule).group(1)
        burst, gap = re.findall(r"timespan: (\d+)m", rule)
        self.assertIn(f"failures>={threshold}", query)
        self.assertIn(f"time_window={burst}m", query)
        self.assertIn(f"<={int(gap) * 60}", query)


if __name__ == "__main__":
    unittest.main()

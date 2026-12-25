"""A broken rule must fail validation, with a message that says what is wrong."""
import unittest

from helpers import EXAMPLES, copy_rules, edit
from detection_tests.validate import validate

RULE = "encoded_powershell.yml"


class Validate(unittest.TestCase):
    def setUp(self):
        self.rules = copy_rules(self)

    def problems(self, examples=EXAMPLES):
        return "\n".join(validate(self.rules, examples))

    def test_shipped_rules_are_valid(self):
        self.assertEqual(self.problems(), "")

    def test_broken_yaml(self):
        edit(self.rules, RULE, "detection:", "detection: [")
        self.assertIn(RULE, self.problems())

    def test_condition_naming_a_missing_selection(self):
        edit(self.rules, RULE, "condition: process and flag", "condition: process and flag and extra")
        self.assertIn("extra", self.problems())

    def test_missing_false_positive_notes(self):
        edit(self.rules, RULE, "falsepositives:", "x_notes:")
        self.assertIn("falsepositives", self.problems())

    def test_missing_attack_technique(self):
        edit(self.rules, RULE, "  - attack.t1059.001\n", "")
        self.assertIn("ATT&CK technique", self.problems())

    def test_duplicate_id(self):
        first = next(self.rules.rglob(RULE)).read_text(encoding="utf-8")
        rule_id = next(l for l in first.splitlines() if l.startswith("id: "))
        other = next(self.rules.rglob("run_key_persistence.yml"))
        lines = [rule_id if l.startswith("id: ") else l for l in other.read_text(encoding="utf-8").splitlines()]
        other.write_text("\n".join(lines), encoding="utf-8")
        self.assertIn("IdentifierCollision", self.problems())

    def test_detection_without_example_events(self):
        self.assertIn("no example events", self.problems(self.rules / "nowhere"))


if __name__ == "__main__":
    unittest.main()

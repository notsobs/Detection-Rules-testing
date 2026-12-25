"""Each rule is run against labelled events, and every case must behave as written down."""
import unittest

from helpers import EXAMPLES, RULES, copy_rules, edit
from detection_tests.evaluate import EvaluationError, load_cases, run_all, run_rule

DETECTIONS = {
    "encoded_powershell",
    "scheduled_task_user_path",
    "run_key_persistence",
    "ssh_password_spraying",
    "ssh_burst_then_success",
}


class Behaviour(unittest.TestCase):
    def test_every_case_behaves_as_expected(self):
        results = run_all(RULES, EXAMPLES)
        self.assertEqual({r.rule for r in results}, DETECTIONS)
        for r in results:
            with self.subTest(rule=r.rule, case=r.case):
                self.assertEqual(r.matched, r.expected, r.why)

    def test_every_rule_has_a_caught_attack_and_a_quiet_benign_case(self):
        for rule, cases in load_cases(EXAMPLES).items():
            kinds = {(c["label"], c["expect"]) for c in cases}
            with self.subTest(rule=rule):
                self.assertIn(("malicious", "match"), kinds)
                self.assertIn(("benign", "no_match"), kinds)

    def test_correlation_window_is_inclusive_at_ten_minutes(self):
        def spray(last):
            times = ["19:00:00", "19:01:00", "19:02:00", "19:03:00", last]
            return [
                f"2026-11-09T{t}+00:00 ubuntu-server sshd[1]: Failed password for user{i} from 192.168.56.104 port 1 ssh2"
                for i, t in enumerate(times)
            ]
        self.assertTrue(run_rule(RULES, "ssh_password_spraying", spray("19:10:00")))
        self.assertFalse(run_rule(RULES, "ssh_password_spraying", spray("19:10:01")))

    def test_misspelled_field_is_an_error_not_a_silent_miss(self):
        rules = copy_rules(self)
        edit(rules, "encoded_powershell.yml", "CommandLine|", "ComandLine|")
        with self.assertRaisesRegex(EvaluationError, "ComandLine"):
            run_rule(rules, "encoded_powershell", [{"timestamp": "2026-11-09T19:00:00+00:00", "Image": "x"}])


if __name__ == "__main__":
    unittest.main()

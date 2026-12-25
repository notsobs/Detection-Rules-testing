"""Break each rule on purpose. If the example events still pass, they prove nothing."""
import unittest

from helpers import EXAMPLES, copy_rules, edit
from detection_tests.evaluate import run_all

# (rule file, original text, broken text, what the change would do in real life)
MUTATIONS = [
    ("encoded_powershell.yml", "' -encode'", "' -enco'", "also fires on -Encoding utf8"),
    ("encoded_powershell.yml", "      - ' -enc '\n", "", "misses the most common short form"),
    ("encoded_powershell.yml", "process and flag", "flag", "fires on programs that are not PowerShell"),
    ("encoded_powershell.yml", "|windash", "", "misses the /enc spelling"),
    ("scheduled_task_user_path.yml", "create and user_path", "create", "fires on every new task"),
    ("scheduled_task_user_path.yml", "process and create and", "process and", "fires on queries and deletes"),
    ("scheduled_task_user_path.yml", "      - '\\Users\\Public\\'\n", "", "misses C:\\Users\\Public"),
    ("run_key_persistence.yml", "run_key and suspicious_value", "run_key", "fires on every startup entry"),
    ("run_key_persistence.yml", "run_key and suspicious_value", "suspicious_value", "fires outside Run keys"),
    ("run_key_persistence.yml", "      - '\\CurrentVersion\\RunOnce\\'\n", "", "misses RunOnce"),
    ("ssh_password_spraying.yml", "gte: 5", "gte: 4", "threshold too low"),
    ("ssh_password_spraying.yml", "gte: 5", "gte: 6", "threshold too high"),
    ("ssh_password_spraying.yml", "type: value_count", "type: event_count", "counts attempts, not accounts"),
    ("ssh_password_spraying.yml", "timespan: 10m", "timespan: 1h", "window too long"),
    ("ssh_burst_then_success.yml", "type: temporal_ordered", "type: temporal", "ignores the order"),
    ("ssh_burst_then_success.yml", "gte: 5", "gte: 2", "fires on ordinary typos"),
    ("ssh_burst_then_success.yml", "gte: 5", "gte: 6", "threshold too high"),
]


class Regressions(unittest.TestCase):
    def test_each_deliberate_break_is_caught(self):
        for file_name, old, new, effect in MUTATIONS:
            with self.subTest(rule=file_name, effect=effect):
                rules = copy_rules(self)
                edit(rules, file_name, old, new)
                only = file_name.removesuffix(".yml")
                wrong = [r for r in run_all(rules, EXAMPLES, only=only) if r.matched != r.expected]
                self.assertTrue(wrong, f"no example noticed that the rule now {effect}")


if __name__ == "__main__":
    unittest.main()

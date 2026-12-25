"""Raw sshd lines are parsed with the same regex Splunk would use (configs/props.conf)."""
import unittest

import helpers  # noqa: F401
from detection_tests.events import EventError, parse_sshd, prepare

PREFIX = "2026-11-09T19:38:51+00:00 ubuntu-server sshd[2211]: "


class ParseSshd(unittest.TestCase):
    def test_failed_login_fields(self):
        event = parse_sshd(PREFIX + "Failed password for labadmin from 192.168.56.104 port 50122 ssh2")
        self.assertEqual((event["user"], event["src_ip"]), ("labadmin", "192.168.56.104"))
        self.assertEqual(event["timestamp"], "2026-11-09T19:38:51+00:00")

    def test_invalid_user_prefix_is_not_part_of_the_name(self):
        event = parse_sshd(PREFIX + "Failed password for invalid user admin from 192.168.56.104 port 1 ssh2")
        self.assertEqual(event["user"], "admin")

    def test_username_cannot_spoof_the_source_address(self):
        line = "Failed password for invalid user x from 10.0.0.1 port 22 ssh2 from 192.168.56.104 port 50122 ssh2"
        self.assertEqual(parse_sshd(PREFIX + line)["src_ip"], "192.168.56.104")

    def test_openssh_session_process_name(self):
        line = "2026-11-09T19:38:51+00:00 ubuntu-server sshd-session[9]: Accepted password for bob from 192.168.56.20 port 5 ssh2"
        self.assertEqual(parse_sshd(line)["user"], "bob")

    def test_line_without_utc_offset_is_rejected(self):
        with self.assertRaisesRegex(EventError, "UTC offset"):
            parse_sshd("2026-11-09T19:38:51 ubuntu-server sshd[1]: Failed password for bob from 192.168.56.20 port 5 ssh2")

    def test_unrelated_line_keeps_empty_login_fields(self):
        event = parse_sshd(PREFIX + "Server listening on 0.0.0.0 port 22.")
        self.assertIsNone(event["user"])
        self.assertIsNone(event["src_ip"])


class PrepareWindowsEvents(unittest.TestCase):
    def test_unknown_field_is_rejected(self):
        with self.assertRaisesRegex(EventError, "ComandLine"):
            prepare("process_creation", [{"timestamp": "2026-11-09T19:00:00+00:00", "ComandLine": "x"}])

    def test_missing_field_is_none(self):
        event = prepare("process_creation", [{"timestamp": "2026-11-09T19:00:00+00:00", "Image": "a.exe"}])[0]
        self.assertIsNone(event["CommandLine"])


if __name__ == "__main__":
    unittest.main()

import unittest

from datetime import datetime, timedelta, timezone
from .privilege_detector import PrivilegeDetector


class TestPrivilegeDetector(unittest.TestCase):

    def setUp(self):

        self.detector = PrivilegeDetector()

        self.base_time = datetime(
            2026, 12, 23,
            12, 0, 0,
            tzinfo=timezone.utc
        )

    def simulate_event(
        self,
        seconds,
        username="kali",
        count=1,
        cursor=None,
        hostname="kali",
        boot_id="boot001"
    ):

        timestamp = self.base_time + timedelta(
            seconds=seconds
        )

        return {
            "time": timestamp.isoformat(),
            "hostname": hostname,
            "pid": 5001,
            "boot_id": boot_id,
            "cursor": cursor or f"{username}-{seconds}",
            "message": (
                f"{username} : {count} incorrect password "
                f"attempts ; TTY=pts/0"
            )
        }

    def test_single_failure(self):

        events = [
            self.simulate_event(0)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 0)

    def test_repeated_failures(self):

        events = [
            self.simulate_event(0),
            self.simulate_event(15),
            self.simulate_event(30)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["count"], 3)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")
        self.assertEqual(alerts[0]["username"], "kali")

    def test_summary_failure_count(self):

        events = [
            self.simulate_event(0, count=3)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["count"], 3)

    def test_time_window_expiry(self):

        events = [
            self.simulate_event(0),
            self.simulate_event(40),
            self.simulate_event(80)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 0)

    def test_time_window_boundary(self):

        events = [
            self.simulate_event(0),
            self.simulate_event(30),
            self.simulate_event(60)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)

    def test_duplicate_prevention(self):

        event = self.simulate_event(
            0,
            cursor="duplicate001"
        )

        alerts = self.detector.detect([
            event,
            event,
            event
        ])

        self.assertEqual(len(alerts), 0)

    def test_multiple_users(self):

        events = [
            self.simulate_event(0, username="kali"),
            self.simulate_event(10, username="alice"),
            self.simulate_event(20, username="kali"),
            self.simulate_event(30, username="alice")
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 0)

    def test_alert_cooldown(self):

        events = [
            self.simulate_event(0),
            self.simulate_event(10),
            self.simulate_event(20),
            self.simulate_event(30),
            self.simulate_event(40)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)

    def test_cooldown_expiry(self):

        events = [
            self.simulate_event(0, count=3),
            self.simulate_event(65, count=3)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 2)

    def test_normal_sudo_event(self):

        event = self.simulate_event(0)

        event["message"] = (
            "kali : TTY=pts/0 ; "
            "PWD=/home/kali ; "
            "USER=root ; COMMAND=/usr/bin/apt update"
        )

        alerts = self.detector.detect([event])

        self.assertEqual(len(alerts), 0)

    def test_different_hosts(self):

        events = [
            self.simulate_event(0, hostname="host1"),
            self.simulate_event(10, hostname="host2"),
            self.simulate_event(20, hostname="host1")
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 0)

    def test_different_boot_sessions(self):

        events = [
            self.simulate_event(0, boot_id="boot001"),
            self.simulate_event(10, boot_id="boot001"),
            self.simulate_event(20, boot_id="boot002")
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()

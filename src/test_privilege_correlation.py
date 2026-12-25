import unittest

from datetime import datetime, timedelta, timezone
from .privilege_detector import PrivilegeDetector


class TestPrivilegeCorrelation(unittest.TestCase):

    def setUp(self):

        self.detector = PrivilegeDetector()

        self.base_time = datetime(
            2026, 12, 23,
            12, 0, 0,
            tzinfo=timezone.utc
        )

    def create_event(
        self,
        seconds,
        success=False,
        username="kali",
        hostname="kali",
        boot_id="boot001",
        count=1
    ):

        timestamp = self.base_time + timedelta(
            seconds=seconds
        )

        if success:

            message = (
                "pam_unix(sudo:session): "
                "session opened for user root(uid=0) "
                f"by {username}(uid=1000)"
            )

        else:

            message = (
                f"{username} : {count} incorrect password "
                "attempts ; TTY=pts/0"
            )

        return {
            "time": timestamp.isoformat(),
            "hostname": hostname,
            "pid": 9001,
            "boot_id": boot_id,
            "cursor": f"event-{seconds}-{success}",
            "message": message
        }

    def test_success_after_failures(self):

        events = [
            self.create_event(0),
            self.create_event(10),
            self.create_event(20),
            self.create_event(40, success=True)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 2)

        self.assertEqual(
            alerts[0]["severity"], "MEDIUM"
        )

        self.assertEqual(
            alerts[1]["severity"], "HIGH"
        )

        self.assertEqual(
            alerts[1]["event"],
            "Successful Sudo After Repeated Failures"
        )

        self.assertEqual(alerts[1]["count"], 3)

    def test_success_without_failures(self):

        events = [
            self.create_event(0, success=True)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 0)

    def test_insufficient_failures(self):

        events = [
            self.create_event(0),
            self.create_event(10),
            self.create_event(20, success=True)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 0)

    def test_expired_success_window(self):

        events = [
            self.create_event(0, count=3),
            self.create_event(121, success=True)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_success_window_boundary(self):

        events = [
            self.create_event(0, count=3),
            self.create_event(120, success=True)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[1]["severity"], "HIGH")

    def test_different_user(self):

        events = [
            self.create_event(0, count=3),
            self.create_event(
                30,
                success=True,
                username="alice"
            )
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_different_host(self):

        events = [
            self.create_event(0, count=3),
            self.create_event(
                30,
                success=True,
                hostname="server2"
            )
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_different_boot(self):

        events = [
            self.create_event(0, count=3),
            self.create_event(
                30,
                success=True,
                boot_id="boot002"
            )
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_duplicate_success_prevention(self):

        events = [
            self.create_event(0, count=3),
            self.create_event(20, success=True),
            self.create_event(40, success=True)
        ]

        alerts = self.detector.detect(events)

        high_alerts = [
            alert for alert in alerts
            if alert["severity"] == "HIGH"
        ]

        self.assertEqual(len(high_alerts), 1)

    def test_counter_reset(self):

        events = [
            self.create_event(0, count=3),
            self.create_event(10, success=True),
            self.create_event(20),
            self.create_event(30),
            self.create_event(40, success=True)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[1]["severity"], "HIGH")

    def test_correlation_across_scans(self):

        first_scan = [
            self.create_event(0, count=3)
        ]

        second_scan = [
            self.create_event(30, success=True)
        ]

        first_alerts = self.detector.detect(first_scan)
        second_alerts = self.detector.detect(second_scan)

        self.assertEqual(len(first_alerts), 1)
        self.assertEqual(len(second_alerts), 1)

        self.assertEqual(
            second_alerts[0]["severity"],
            "HIGH"
        )


if __name__ == "__main__":
    unittest.main()

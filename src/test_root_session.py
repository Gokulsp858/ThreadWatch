import unittest

from .root_session_detector import RootSessionDetector


class TestRootSessionDetector(unittest.TestCase):

    def setUp(self):

        self.detector = RootSessionDetector()

    def create_event(
        self,
        username="kali",
        uid=1000,
        service="sudo",
        hour=12,
        target="root",
        target_uid=0
    ):

        return {
            "time": (
                f"2026-12-23T{hour:02d}:00:00+05:30"
            ),
            "hostname": "kali",
            "message": (
                f"pam_unix({service}:session): "
                f"session opened for user "
                f"{target}(uid={target_uid}) "
                f"by {username}(uid={uid})"
            )
        }

    def test_approved_admin(self):

        events = [
            self.create_event()
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 0)

    def test_unexpected_admin(self):

        events = [
            self.create_event(
                username="test_user",
                uid=1005
            )
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Unexpected Root Session"
        )

    def test_after_hours(self):

        events = [
            self.create_event(hour=23)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

        self.assertEqual(
            alerts[0]["event"],
            "After Hours Root Session"
        )

    def test_early_morning(self):

        events = [
            self.create_event(hour=5)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_working_hours_start(self):

        events = [
            self.create_event(hour=8)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 0)

    def test_working_hours_end(self):

        events = [
            self.create_event(hour=22)
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_cron_exclusion(self):

        events = [
            self.create_event(
                username="root",
                uid=0,
                service="cron",
                hour=2
            )
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 0)

    def test_unexpected_su(self):

        events = [
            self.create_event(
                username="test_user",
                uid=1005,
                service="su"
            )
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Unexpected Switch to Root"
        )

    def test_direct_root_ssh(self):

        events = [
            self.create_event(
                username="root",
                uid=0,
                service="sshd"
            )
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Direct Root Login"
        )

    def test_direct_root_login(self):

        events = [
            self.create_event(
                username="root",
                uid=0,
                service="login"
            )
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_non_root_session(self):

        events = [
            self.create_event(
                username="root",
                uid=0,
                service="su",
                target="kali",
                target_uid=1000
            )
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 0)

    def test_root_to_root(self):

        events = [
            self.create_event(
                username="root",
                uid=0,
                service="su"
            )
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 0)

    def test_unknown_service(self):

        events = [
            self.create_event(
                username="test_user",
                service="unknown"
            )
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 0)

    def test_invalid_timestamp(self):

        event = self.create_event()
        event["time"] = "invalid-time"

        alerts = self.detector.detect([event])

        self.assertEqual(len(alerts), 0)

    def test_multiple_events(self):

        events = [
            self.create_event(),
            self.create_event(hour=23),
            self.create_event(
                username="test_user",
                uid=1005
            ),
            self.create_event(
                username="root",
                uid=0,
                service="cron"
            )
        ]

        alerts = self.detector.detect(events)

        self.assertEqual(len(alerts), 2)

        self.assertEqual(
            {a["severity"] for a in alerts},
            {"HIGH", "MEDIUM"}
        )


if __name__ == "__main__":
    unittest.main()

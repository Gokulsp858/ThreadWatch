import unittest

from copy import deepcopy
from .account_detector import detect_account_changes


class TestAccountDetector(unittest.TestCase):

    def setUp(self):

        self.baseline = {
            "root": {
                "username": "root",
                "uid": 0,
                "gid": 0,
                "home": "/root",
                "shell": "/bin/bash",
                "account_type": "PRIVILEGED"
            },
            "kali": {
                "username": "kali",
                "uid": 1000,
                "gid": 1000,
                "home": "/home/kali",
                "shell": "/usr/bin/zsh",
                "account_type": "REGULAR"
            }
        }

        self.current = deepcopy(self.baseline)

    def detect(self):

        return detect_account_changes(
            self.baseline,
            self.current
        )

    def test_no_changes(self):

        alerts = self.detect()

        self.assertEqual(len(alerts), 0)

    def test_new_regular_user(self):

        self.current["demo"] = {
            "username": "demo",
            "uid": 1005,
            "gid": 1005,
            "home": "/home/demo",
            "shell": "/bin/bash",
            "account_type": "REGULAR"
        }

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")
        self.assertEqual(
            alerts[0]["event"],
            "New User Account Created"
        )

    def test_new_uid_zero_account(self):

        self.current["demo_root"] = {
            "username": "demo_root",
            "uid": 0,
            "gid": 0,
            "home": "/home/demo_root",
            "shell": "/bin/bash",
            "account_type": "PRIVILEGED"
        }

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")
        self.assertEqual(
            alerts[0]["event"],
            "New UID 0 Account Created"
        )

    def test_uid_zero_escalation(self):

        self.current["kali"]["uid"] = 0

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")
        self.assertEqual(
            alerts[0]["event"],
            "Account Changed to UID 0"
        )

    def test_account_deletion(self):

        del self.current["kali"]

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")
        self.assertEqual(
            alerts[0]["event"],
            "User Account Deleted"
        )

    def test_privileged_account_deletion(self):

        del self.current["root"]

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_uid_modification(self):

        self.current["kali"]["uid"] = 2000

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["event"],
            "Account UID Modified"
        )

    def test_gid_modification(self):

        self.current["kali"]["gid"] = 2000

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["event"],
            "Primary Group Modified"
        )

    def test_shell_modification(self):

        self.current["kali"]["shell"] = "/bin/bash"

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["event"],
            "Login Shell Modified"
        )

    def test_home_modification(self):

        self.current["kali"]["home"] = "/opt/kali"

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "INFO")
        self.assertEqual(
            alerts[0]["event"],
            "Home Directory Modified"
        )

    def test_system_account_creation(self):

        self.current["demo_service"] = {
            "username": "demo_service",
            "uid": 500,
            "gid": 500,
            "home": "/var/lib/demo",
            "shell": "/usr/sbin/nologin",
            "account_type": "SYSTEM_OR_OTHER"
        }

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "INFO")

    def test_multiple_modifications(self):

        self.current["kali"]["uid"] = 0
        self.current["kali"]["gid"] = 2000
        self.current["kali"]["shell"] = "/bin/bash"

        alerts = self.detect()

        self.assertEqual(len(alerts), 3)

        self.assertEqual(
            {a["event"] for a in alerts},
            {
                "Account Changed to UID 0",
                "Primary Group Modified",
                "Login Shell Modified"
            }
        )

    def test_baseline_preserved(self):

        original = deepcopy(self.baseline)

        self.current["kali"]["uid"] = 0

        self.detect()

        self.assertEqual(self.baseline, original)


if __name__ == "__main__":
    unittest.main()

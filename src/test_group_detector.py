import unittest

from copy import deepcopy
from .group_detector import detect_group_changes


class TestGroupDetector(unittest.TestCase):

    def create_group(self, name, gid, members, severity):

        return {
            "name": name,
            "gid": gid,
            "primary_members": [],
            "supplementary_members": list(members),
            "members": list(members),
            "privileged": True,
            "severity": severity
        }

    def setUp(self):

        self.baseline = {
            "sudo": self.create_group(
                "sudo", 27, ["kali"], "HIGH"
            ),
            "docker": self.create_group(
                "docker", 966, [], "HIGH"
            ),
            "adm": self.create_group(
                "adm", 4, ["kali"], "MEDIUM"
            )
        }

        self.current = deepcopy(self.baseline)

    def detect(self):

        return detect_group_changes(
            self.baseline,
            self.current
        )

    def add_member(self, group, username):

        self.current[group]["members"].append(username)

        self.current[group][
            "supplementary_members"
        ].append(username)

    def test_no_changes(self):

        alerts = self.detect()

        self.assertEqual(len(alerts), 0)

    def test_sudo_member_added(self):

        self.add_member("sudo", "demo_user")

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "User Added to Privileged Group"
        )

        self.assertEqual(
            alerts[0]["source"],
            "demo_user | sudo"
        )

    def test_docker_member_added(self):

        self.add_member("docker", "demo_user")

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_adm_member_added(self):

        self.add_member("adm", "demo_user")

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_member_removed(self):

        self.current["sudo"]["members"] = []
        self.current["sudo"]["supplementary_members"] = []

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

        self.assertEqual(
            alerts[0]["event"],
            "User Removed from Privileged Group"
        )

    def test_sensitive_group_created(self):

        self.current["wheel"] = self.create_group(
            "wheel", 99, [], "HIGH"
        )

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["event"],
            "Sensitive Group Created"
        )

    def test_group_created_with_members(self):

        self.current["wheel"] = self.create_group(
            "wheel", 99, ["demo_user"], "HIGH"
        )

        alerts = self.detect()

        self.assertEqual(len(alerts), 2)

        self.assertEqual(
            {a["severity"] for a in alerts},
            {"HIGH", "MEDIUM"}
        )

    def test_sensitive_group_deleted(self):

        del self.current["sudo"]

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Sensitive Group Deleted"
        )

    def test_gid_modified(self):

        self.current["sudo"]["gid"] = 999

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Privileged Group GID Modified"
        )

    def test_membership_type_changed(self):

        self.current["sudo"]["primary_members"] = [
            "kali"
        ]

        self.current["sudo"]["supplementary_members"] = []

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["event"],
            "Privileged Membership Type Changed"
        )

    def test_normal_group_ignored(self):

        self.current["students"] = self.create_group(
            "students", 3000, ["demo_user"], "INFO"
        )

        self.current["students"]["privileged"] = False

        alerts = self.detect()

        self.assertEqual(len(alerts), 0)

    def test_multiple_members_added(self):

        self.add_member("sudo", "alice")
        self.add_member("sudo", "bob")
        self.add_member("docker", "demo_user")

        alerts = self.detect()

        self.assertEqual(len(alerts), 3)

        self.assertTrue(
            all(a["severity"] == "HIGH" for a in alerts)
        )

    def test_member_order_ignored(self):

        self.baseline["sudo"]["members"] = [
            "kali", "alice"
        ]

        self.current["sudo"]["members"] = [
            "alice", "kali"
        ]

        alerts = self.detect()

        self.assertEqual(len(alerts), 0)

    def test_baseline_preserved(self):

        original = deepcopy(self.baseline)

        self.add_member("sudo", "demo_user")

        self.detect()

        self.assertEqual(self.baseline, original)


if __name__ == "__main__":
    unittest.main()

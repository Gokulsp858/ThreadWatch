import unittest

from copy import deepcopy
from .sudoers_detector import detect_sudoers_changes


class TestSudoersDetector(unittest.TestCase):

    def setUp(self):

        self.path = "/etc/sudoers"

        self.baseline = {
            self.path: {
                "path": self.path,
                "name": "sudoers",
                "type": "REGULAR",
                "uid": 0,
                "gid": 0,
                "permissions": "0440",
                "size": 6617,
                "inode": 4720812,
                "device": 100,
                "mtime_ns": 1000000,
                "ctime_ns": 1000000,
                "modified": "2026-12-23T12:00:00+05:30"
            }
        }

        self.current = deepcopy(self.baseline)

    def detect(self):

        return detect_sudoers_changes(
            self.baseline,
            self.current
        )

    def test_no_changes(self):

        alerts = self.detect()

        self.assertEqual(len(alerts), 0)

    def test_file_creation(self):

        new_path = "/etc/sudoers.d/demo"

        self.current[new_path] = dict(
            self.baseline[self.path],
            path=new_path,
            name="demo",
            inode=9001
        )

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Sudoers Configuration Created"
        )

    def test_file_deletion(self):

        del self.current[self.path]

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Sudoers Configuration Deleted"
        )

    def test_permission_change(self):

        self.current[self.path]["permissions"] = "0644"

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Sudoers Permissions Modified"
        )

    def test_owner_change(self):

        self.current[self.path]["uid"] = 1000

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Sudoers Owner Modified"
        )

    def test_group_change(self):

        self.current[self.path]["gid"] = 1000

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["event"],
            "Sudoers Group Modified"
        )

    def test_inode_change(self):

        self.current[self.path]["inode"] = 999999

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["event"],
            "Sudoers File Replaced"
        )

    def test_device_change(self):

        self.current[self.path]["device"] = 200

        self.assertEqual(
            [(a["event"], a["severity"]) for a in self.detect()],
            [("Sudoers Path Device Changed", "HIGH")]
        )

    def move_devices(self):

        p = "/etc/sudoers.d/demo"

        self.baseline[p] = dict(
            self.baseline[self.path],
            path=p,
            inode=9001
        )

        self.current = deepcopy(self.baseline)

        for entry in self.current.values():
            entry["device"] = 200

    def test_uniform_device_change(self):

        self.move_devices()

        self.assertEqual(
            [(a["event"], a["severity"]) for a in self.detect()],
            [("Sudoers Filesystem Device Changed", "MEDIUM")]
        )

    def test_device_and_permissions(self):

        self.move_devices()
        self.current[self.path]["permissions"] = "0644"

        self.assertIn(
            ("Sudoers Permissions Modified", "HIGH"),
            [(a["event"], a["severity"]) for a in self.detect()]
        )

    def test_device_and_inode(self):

        self.move_devices()
        self.current[self.path]["inode"] += 1

        self.assertIn(
            ("Sudoers File Replaced", "HIGH"),
            [(a["event"], a["severity"]) for a in self.detect()]
        )

    def test_file_size_change(self):

        self.current[self.path]["size"] = 7000

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Sudoers File Modification Detected"
        )

    def test_modification_timestamp(self):

        self.current[self.path]["mtime_ns"] = 2000000

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["event"],
            "Sudoers File Modification Detected"
        )

    def test_metadata_change(self):

        self.current[self.path]["ctime_ns"] = 3000000

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

        self.assertEqual(
            alerts[0]["event"],
            "Sudoers Metadata Changed"
        )

    def test_file_type_change(self):

        self.current[self.path]["type"] = "SYMLINK"

        alerts = self.detect()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Sudoers File Type Modified"
        )

    def test_unexpected_new_file_type(self):

        new_path = "/etc/sudoers.d/demo_link"

        self.current[new_path] = dict(
            self.baseline[self.path],
            path=new_path,
            name="demo_link",
            type="SYMLINK",
            inode=9002
        )

        alerts = self.detect()

        self.assertEqual(len(alerts), 2)

        self.assertIn(
            "Unexpected Sudoers File Type",
            {a["event"] for a in alerts}
        )

    def test_multiple_changes(self):

        self.current[self.path]["uid"] = 1000
        self.current[self.path]["gid"] = 1000
        self.current[self.path]["permissions"] = "0644"

        alerts = self.detect()

        self.assertEqual(len(alerts), 3)

        self.assertTrue(
            all(
                alert["severity"] == "HIGH"
                for alert in alerts
            )
        )

    def test_baseline_preserved(self):

        original = deepcopy(self.baseline)

        self.current[self.path]["size"] = 8000

        self.detect()

        self.assertEqual(self.baseline, original)


if __name__ == "__main__":
    unittest.main()

import unittest
import tempfile
import json

from pathlib import Path
from unittest.mock import patch

from .state_manager import StateManager


class TestStateManager(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)

        self.manager = StateManager(
            "test_monitor",
            self.directory
        )

        self.alerts = {
            ("Suspicious Process", "python"),
            ("New Listening Port", "8080")
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_missing_state(self):

        self.assertEqual(
            self.manager.load(),
            set()
        )

    def test_save_state(self):

        self.manager.save(self.alerts)

        self.assertTrue(
            self.manager.path.exists()
        )

    def test_restore_state(self):

        self.manager.save(self.alerts)

        self.assertEqual(
            self.manager.load(),
            self.alerts
        )

    def test_restart_persistence(self):

        self.manager.save(self.alerts)

        restarted = StateManager(
            "test_monitor",
            self.directory
        )

        self.assertEqual(
            restarted.load(),
            self.alerts
        )

    def test_empty_state(self):

        self.manager.save(set())

        self.assertEqual(
            self.manager.load(),
            set()
        )

    def test_alert_removal(self):

        self.manager.save(self.alerts)

        remaining = {
            ("Suspicious Process", "python")
        }

        self.manager.save(remaining)

        self.assertEqual(
            self.manager.load(),
            remaining
        )

    def test_duplicate_prevention(self):

        self.manager.save(self.alerts)

        restored = self.manager.load()

        current = self.alerts.copy()

        new_alerts = current - restored

        self.assertEqual(
            len(new_alerts),
            0
        )

    def test_alert_reappearance(self):

        self.manager.save(self.alerts)

        self.manager.save(set())

        restored = self.manager.load()

        new_alerts = self.alerts - restored

        self.assertEqual(
            len(new_alerts),
            2
        )

    def test_integer_values(self):

        alerts = {
            ("Process", 1234),
            ("Port", 8080)
        }

        self.manager.save(alerts)

        self.assertEqual(
            self.manager.load(),
            alerts
        )

    def test_invalid_monitor_name(self):

        with self.assertRaises(ValueError):

            StateManager(
                "../invalid",
                self.directory
            )

    def test_corrupted_json(self):

        self.manager.path.write_text(
            "{invalid json"
        )

        with self.assertRaises(ValueError):
            self.manager.load()

    def test_invalid_version(self):

        data = {
            "version": 999,
            "monitor": "test_monitor",
            "active_alerts": []
        }

        self.manager.path.write_text(
            json.dumps(data)
        )

        with self.assertRaises(ValueError):
            self.manager.load()

    def test_monitor_mismatch(self):

        data = {
            "version": 1,
            "monitor": "other_monitor",
            "active_alerts": []
        }

        self.manager.path.write_text(
            json.dumps(data)
        )

        with self.assertRaises(ValueError):
            self.manager.load()

    def test_invalid_alert_key(self):

        with self.assertRaises(ValueError):
            self.manager.save({"invalid"})

    def test_file_permissions(self):

        self.manager.save(self.alerts)

        permissions = (
            self.manager.path.stat().st_mode
            & 0o777
        )

        self.assertEqual(
            permissions,
            0o600
        )

    def test_independent_monitors(self):

        other = StateManager(
            "other_monitor",
            self.directory
        )

        self.manager.save(self.alerts)

        other.save({
            ("Account Created", "demo")
        })

        self.assertEqual(
            len(self.manager.load()),
            2
        )

        self.assertEqual(
            len(other.load()),
            1
        )

    def test_atomic_save_failure(self):

        self.manager.save(self.alerts)

        with patch(
            "src.state_manager.os.replace",
            side_effect=OSError("Simulated failure")
        ):

            with self.assertRaises(OSError):
                self.manager.save(set())

        self.assertEqual(
            self.manager.load(),
            self.alerts
        )

        temporary_files = list(
            self.directory.glob("*.tmp")
        )

        self.assertEqual(
            len(temporary_files),
            0
        )


if __name__ == "__main__":
    unittest.main()

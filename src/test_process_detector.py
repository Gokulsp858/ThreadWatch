import unittest
from unittest.mock import patch
from .process_detector import detect_suspicious_processes


class TestProcessDetector(unittest.TestCase):

    def simulate_process(self, **changes):

        process = {
            "pid": 1001,
            "ppid": 500,
            "name": "test_process",
            "username": "kali",
            "exe": "/usr/bin/bash",
            "status": "running",
            "memory_percent": 1.0,
            "create_time": 1000.0
        }

        process.update(changes)

        return process

    @patch("src.process_detector.collect_processes")
    def test_normal_process(self, mock_collector):

        mock_collector.return_value = [
            self.simulate_process()
        ]

        alerts = detect_suspicious_processes()

        self.assertEqual(len(alerts), 0)

    @patch("src.process_detector.collect_processes")
    def test_suspicious_location(self, mock_collector):

        for path in [
            "/tmp/test_program",
            "/var/tmp/test_program",
            "/dev/shm/test_program"
        ]:

            with self.subTest(path=path):

                mock_collector.return_value = [
                    self.simulate_process(exe=path)
                ]

                alerts = detect_suspicious_processes()

                self.assertEqual(len(alerts), 1)
                self.assertEqual(
                    alerts[0]["event"],
                    "Suspicious Executable Location"
                )
                self.assertEqual(
                    alerts[0]["severity"], "MEDIUM"
                )
                self.assertEqual(
                    alerts[0]["details"], path
                )

    @patch("src.process_detector.collect_processes")
    def test_root_suspicious_location(self, mock_collector):

        mock_collector.return_value = [
            self.simulate_process(
                username="root",
                exe="/tmp/test_program"
            )
        ]

        alerts = detect_suspicious_processes()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")
        self.assertEqual(alerts[0]["username"], "root")

    @patch("src.process_detector.collect_processes")
    def test_zombie_process(self, mock_collector):

        mock_collector.return_value = [
            self.simulate_process(
                status="zombie",
                exe=None
            )
        ]

        alerts = detect_suspicious_processes()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["event"],
            "Zombie Process Detected"
        )
        self.assertEqual(alerts[0]["severity"], "LOW")

    @patch("src.process_detector.collect_processes")
    def test_high_memory_excluded(self, mock_collector):

        mock_collector.return_value = [
            self.simulate_process(
                memory_percent=45.0
            )
        ]

        alerts = detect_suspicious_processes()

        self.assertEqual(len(alerts), 0)

    @patch("src.process_detector.collect_processes")
    def test_missing_executable(self, mock_collector):

        mock_collector.return_value = [
            self.simulate_process(exe=None)
        ]

        alerts = detect_suspicious_processes()

        self.assertEqual(len(alerts), 0)

    @patch("src.process_detector.collect_processes")
    def test_process_identity(self, mock_collector):

        mock_collector.return_value = [
            self.simulate_process(
                pid=5555,
                ppid=2222,
                exe="/tmp/test_program",
                create_time=123456.0
            )
        ]

        alerts = detect_suspicious_processes()

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["pid"], 5555)
        self.assertEqual(alerts[0]["ppid"], 2222)
        self.assertEqual(
            alerts[0]["create_time"], 123456.0
        )


if __name__ == "__main__":
    unittest.main()

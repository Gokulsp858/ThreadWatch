import unittest

from unittest.mock import patch

from .process_network_detector import (
    ProcessNetworkDetector
)


class TestProcessNetworkDetector(unittest.TestCase):

    def setUp(self):

        rules = {
            "monitored_remote_ports": {
                "23": "Telnet",
                "445": "SMB"
            },
            "blocked_ips": ["192.0.2.100"],
            "allowed_ips": [],
            "ignore_loopback": True,
            "monitor_established": True,
            "monitor_syn_sent": True,
            "scan_interval": 5
        }

        with patch(
            "src.connection_detector.load_rules",
            return_value=rules
        ):

            self.detector = ProcessNetworkDetector()

    def create_process(self, **changes):

        process = {
            "pid": 5001,
            "ppid": 1000,
            "name": "demo_process",
            "username": "kali",
            "exe": "/usr/bin/python3",
            "create_time": 1000.0
        }

        process.update(changes)

        return process

    def create_connection(self, **changes):

        connection = {
            "pid": 5001,
            "create_time": 1000.0,
            "protocol": "TCP",
            "family": "IPv4",
            "local_ip": "10.0.2.15",
            "local_port": 50000,
            "remote_ip": "192.0.2.10",
            "remote_port": 443,
            "status": "ESTABLISHED"
        }

        connection.update(changes)

        return connection

    def test_normal_connection(self):

        alerts = self.detector.detect(
            [self.create_process()],
            [self.create_connection()]
        )

        self.assertEqual(len(alerts), 0)

    def test_suspicious_executable(self):

        process = self.create_process(
            exe="/tmp/demo_program"
        )

        alerts = self.detector.detect(
            [process],
            [self.create_connection()]
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Suspicious Process Network Connection"
        )

    def test_all_suspicious_paths(self):

        for path in [
            "/tmp/demo",
            "/var/tmp/demo",
            "/dev/shm/demo"
        ]:

            with self.subTest(path=path):

                process = self.create_process(exe=path)

                alerts = self.detector.detect(
                    [process],
                    [self.create_connection()]
                )

                self.assertEqual(len(alerts), 1)
                self.assertEqual(
                    alerts[0]["severity"], "HIGH"
                )

    def test_root_suspicious_process(self):

        process = self.create_process(
            username="root",
            exe="/tmp/demo"
        )

        alerts = self.detector.detect(
            [process],
            [self.create_connection()]
        )

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["event"],
            "Suspicious Root Process Network Activity"
        )

        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_suspicious_listener(self):

        process = self.create_process(
            exe="/tmp/demo"
        )

        connection = self.create_connection(
            local_ip="0.0.0.0",
            local_port=8080,
            remote_ip=None,
            remote_port=None,
            status="LISTEN"
        )

        alerts = self.detector.detect(
            [process],
            [connection]
        )

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["event"],
            "Suspicious Process Listening on Port"
        )

    def test_normal_listener(self):

        connection = self.create_connection(
            local_ip="127.0.0.1",
            local_port=5001,
            remote_ip=None,
            remote_port=None,
            status="LISTEN"
        )

        alerts = self.detector.detect(
            [self.create_process()],
            [connection]
        )

        self.assertEqual(len(alerts), 0)

    def test_blocklisted_ip(self):

        connection = self.create_connection(
            remote_ip="192.0.2.100"
        )

        alerts = self.detector.detect(
            [self.create_process()],
            [connection]
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Process Connected to Blocklisted IP"
        )

    def test_suspicious_loopback(self):

        process = self.create_process(
            exe="/tmp/demo"
        )

        connection = self.create_connection(
            remote_ip="127.0.0.1"
        )

        alerts = self.detector.detect(
            [process],
            [connection]
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_pid_mismatch(self):

        process = self.create_process(
            exe="/tmp/demo"
        )

        connection = self.create_connection(
            pid=9999
        )

        alerts = self.detector.detect(
            [process],
            [connection]
        )

        self.assertEqual(len(alerts), 0)

    def test_pid_reuse(self):

        process = self.create_process(
            exe="/tmp/demo"
        )

        connection = self.create_connection(
            create_time=2000.0
        )

        alerts = self.detector.detect(
            [process],
            [connection]
        )

        self.assertEqual(len(alerts), 0)

    def test_missing_pid(self):

        connection = self.create_connection(
            pid=None
        )

        alerts = self.detector.detect(
            [self.create_process(exe="/tmp/demo")],
            [connection]
        )

        self.assertEqual(len(alerts), 0)

    def test_missing_creation_time(self):

        connection = self.create_connection(
            create_time=None
        )

        alerts = self.detector.detect(
            [self.create_process(exe="/tmp/demo")],
            [connection]
        )

        self.assertEqual(len(alerts), 0)

    def test_executable_mismatch(self):

        process = self.create_process(
            exe="/tmp/demo"
        )

        connection = self.create_connection(
            executable="/usr/bin/python3"
        )

        alerts = self.detector.detect(
            [process],
            [connection]
        )

        self.assertEqual(len(alerts), 0)

    def test_udp_activity(self):

        process = self.create_process(
            exe="/tmp/demo"
        )

        connection = self.create_connection(
            protocol="UDP",
            status="NONE"
        )

        alerts = self.detector.detect(
            [process],
            [connection]
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_ipv6_activity(self):

        process = self.create_process(
            exe="/tmp/demo"
        )

        connection = self.create_connection(
            remote_ip="2001:db8::10",
            family="IPv6"
        )

        alerts = self.detector.detect(
            [process],
            [connection]
        )

        self.assertEqual(len(alerts), 1)

    def test_invalid_ip(self):

        connection = self.create_connection(
            remote_ip="invalid-address"
        )

        alerts = self.detector.detect(
            [self.create_process(exe="/tmp/demo")],
            [connection]
        )

        self.assertEqual(len(alerts), 0)

    def test_closed_connection(self):

        connection = self.create_connection(
            status="TIME_WAIT"
        )

        alerts = self.detector.detect(
            [self.create_process(exe="/tmp/demo")],
            [connection]
        )

        self.assertEqual(len(alerts), 0)

    def test_multiple_connections(self):

        process = self.create_process(
            exe="/tmp/demo"
        )

        connections = [
            self.create_connection(),
            self.create_connection(
                remote_ip="127.0.0.1"
            ),
            self.create_connection(
                remote_ip="192.0.2.100"
            )
        ]

        alerts = self.detector.detect(
            [process],
            connections
        )

        self.assertEqual(len(alerts), 3)

        self.assertEqual(
            [a["severity"] for a in alerts],
            ["HIGH", "MEDIUM", "HIGH"]
        )


if __name__ == "__main__":
    unittest.main()

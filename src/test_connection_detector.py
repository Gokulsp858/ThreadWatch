import unittest

from unittest.mock import patch
from .connection_detector import ConnectionDetector


class TestConnectionDetector(unittest.TestCase):

    def setUp(self):

        self.rules = {
            "monitored_remote_ports": {
                "23": "Telnet",
                "445": "SMB",
                "3389": "Remote Desktop",
                "5900": "VNC",
                "6667": "IRC"
            },
            "blocked_ips": ["192.0.2.100"],
            "allowed_ips": ["192.0.2.50"],
            "ignore_loopback": True,
            "monitor_established": True,
            "monitor_syn_sent": True,
            "scan_interval": 5
        }

        with patch(
            "src.connection_detector.load_rules",
            return_value=self.rules
        ):

            self.detector = ConnectionDetector()

    def create_connection(self, **changes):

        connection = {
            "pid": 5001,
            "process_name": "test_process",
            "username": "kali",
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

    def test_normal_https(self):

        alerts = self.detector.detect([
            self.create_connection()
        ])

        self.assertEqual(len(alerts), 0)

    def test_blocklisted_ip(self):

        alerts = self.detector.detect([
            self.create_connection(
                remote_ip="192.0.2.100"
            )
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Connection to Blocklisted IP"
        )

    def test_allowlisted_ip(self):

        alerts = self.detector.detect([
            self.create_connection(
                remote_ip="192.0.2.50",
                remote_port=23
            )
        ])

        self.assertEqual(len(alerts), 0)

    def test_monitored_ports(self):

        for port in [23, 445, 3389, 5900, 6667]:

            with self.subTest(port=port):

                alerts = self.detector.detect([
                    self.create_connection(
                        remote_port=port
                    )
                ])

                self.assertEqual(len(alerts), 1)

                self.assertEqual(
                    alerts[0]["severity"],
                    "MEDIUM"
                )

                self.assertEqual(
                    alerts[0]["remote_port"],
                    port
                )

    def test_outbound_attempt(self):

        alerts = self.detector.detect([
            self.create_connection(
                remote_port=23,
                status="SYN_SENT"
            )
        ])

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["event"],
            "Outbound Attempt to Monitored Port"
        )

    def test_established_connection(self):

        alerts = self.detector.detect([
            self.create_connection(
                remote_port=445
            )
        ])

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["event"],
            "Connection with Monitored Remote Port"
        )

    def test_loopback_ignored(self):

        alerts = self.detector.detect([
            self.create_connection(
                remote_ip="127.0.0.1",
                remote_port=23
            )
        ])

        self.assertEqual(len(alerts), 0)

    def test_ipv6_loopback(self):

        alerts = self.detector.detect([
            self.create_connection(
                remote_ip="::1",
                remote_port=445,
                family="IPv6"
            )
        ])

        self.assertEqual(len(alerts), 0)

    def test_ipv6_connection(self):

        alerts = self.detector.detect([
            self.create_connection(
                remote_ip="2001:db8::10",
                remote_port=3389,
                family="IPv6"
            )
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_udp_connection(self):

        alerts = self.detector.detect([
            self.create_connection(
                protocol="UDP",
                remote_port=67,
                status="NONE"
            )
        ])

        self.assertEqual(len(alerts), 0)

    def test_listening_socket(self):

        alerts = self.detector.detect([
            self.create_connection(
                remote_ip=None,
                remote_port=None,
                status="LISTEN"
            )
        ])

        self.assertEqual(len(alerts), 0)

    def test_invalid_ip(self):

        alerts = self.detector.detect([
            self.create_connection(
                remote_ip="invalid-address",
                remote_port=23
            )
        ])

        self.assertEqual(len(alerts), 0)

    def test_missing_remote_port(self):

        alerts = self.detector.detect([
            self.create_connection(
                remote_port=None
            )
        ])

        self.assertEqual(len(alerts), 0)

    def test_unknown_process(self):

        alerts = self.detector.detect([
            self.create_connection(
                pid=None,
                process_name="Unknown",
                remote_port=23
            )
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["process"], "Unknown")

    def test_multiple_connections(self):

        connections = [
            self.create_connection(),
            self.create_connection(
                remote_ip="192.0.2.100"
            ),
            self.create_connection(
                remote_port=445
            ),
            self.create_connection(
                remote_ip="127.0.0.1"
            )
        ]

        alerts = self.detector.detect(connections)

        self.assertEqual(len(alerts), 2)

        self.assertEqual(
            {a["severity"] for a in alerts},
            {"HIGH", "MEDIUM"}
        )

    def test_disabled_established_rule(self):

        self.detector.rules["monitor_established"] = False

        alerts = self.detector.detect([
            self.create_connection(
                remote_port=23
            )
        ])

        self.assertEqual(len(alerts), 0)

    def test_disabled_syn_rule(self):

        self.detector.rules["monitor_syn_sent"] = False

        alerts = self.detector.detect([
            self.create_connection(
                remote_port=445,
                status="SYN_SENT"
            )
        ])

        self.assertEqual(len(alerts), 0)

    def test_ipv4_mapped_ipv6(self):

        alerts = self.detector.detect([
            self.create_connection(
                remote_ip="::ffff:192.0.2.100",
                family="IPv6"
            )
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")


if __name__ == "__main__":
    unittest.main()

import unittest

from copy import deepcopy

from .listening_port_detector import detect_listening_changes
from .listening_port_baseline import build_snapshot
from .listening_port_collector import classify_address


class TestListeningPortDetector(unittest.TestCase):

    def create_listener(
        self,
        ip="127.0.0.1",
        port=5001,
        process="python",
        username="kali",
        executable="/usr/bin/python3.14",
        pid=1001,
        family="IPv4"
    ):

        return {
            "pid": pid,
            "process_name": process,
            "username": username,
            "executable": executable,
            "create_time": 1000.0,
            "protocol": "TCP",
            "family": family,
            "local_ip": ip,
            "local_port": port,
            "status": "LISTEN",
            "scope": classify_address(ip)
        }

    def setUp(self):

        self.listener = self.create_listener()

        self.baseline = build_snapshot([
            self.listener
        ])

    def detect(self, listeners):

        current = build_snapshot(listeners)

        return detect_listening_changes(
            self.baseline,
            current
        )

    def test_no_changes(self):

        alerts = self.detect([self.listener])

        self.assertEqual(len(alerts), 0)

    def test_new_loopback_port(self):

        alerts = self.detect([
            self.listener,
            self.create_listener(port=39073)
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

        self.assertEqual(
            alerts[0]["event"],
            "New Loopback Listening Port"
        )

    def test_all_interface_listener(self):

        alerts = self.detect([
            self.listener,
            self.create_listener(
                ip="0.0.0.0",
                port=8080
            )
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "New All-Interface Listening Port"
        )

    def test_private_network_listener(self):

        alerts = self.detect([
            self.listener,
            self.create_listener(
                ip="192.168.56.10",
                port=9000
            )
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_public_address_listener(self):

        alerts = self.detect([
            self.listener,
            self.create_listener(
                ip="8.8.8.8",
                port=8080
            )
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "New Public Address Listening Port"
        )

    def test_listener_disappeared(self):

        alerts = self.detect([])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "INFO")

        self.assertEqual(
            alerts[0]["event"],
            "Listening Port No Longer Observed"
        )

    def test_exposure_increased(self):

        alerts = self.detect([
            self.create_listener(
                ip="0.0.0.0",
                port=5001
            )
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

        self.assertEqual(
            alerts[0]["event"],
            "Listening Port Exposure Increased"
        )

    def test_private_exposure_increased(self):

        alerts = self.detect([
            self.create_listener(
                ip="10.0.2.15",
                port=5001
            )
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_pid_change_ignored(self):

        alerts = self.detect([
            self.create_listener(pid=9999)
        ])

        self.assertEqual(len(alerts), 0)

    def test_process_name_changed(self):

        alerts = self.detect([
            self.create_listener(
                process="different_process"
            )
        ])

        self.assertEqual(len(alerts), 1)

        self.assertEqual(
            alerts[0]["event"],
            "Listening Process Identity Changed"
        )

    def test_executable_changed(self):

        alerts = self.detect([
            self.create_listener(
                executable="/opt/demo/application"
            )
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_username_changed(self):

        alerts = self.detect([
            self.create_listener(username="root")
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_ipv6_loopback(self):

        alerts = self.detect([
            self.listener,
            self.create_listener(
                ip="::1",
                port=8080,
                family="IPv6"
            )
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["scope"], "LOOPBACK")

    def test_ipv6_all_interfaces(self):

        alerts = self.detect([
            self.listener,
            self.create_listener(
                ip="::",
                port=8080,
                family="IPv6"
            )
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_unknown_process(self):

        alerts = self.detect([
            self.listener,
            self.create_listener(
                port=39073,
                process="Unknown",
                username="Unknown",
                executable=None,
                pid=None
            )
        ])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_duplicate_listener(self):

        alerts = self.detect([
            self.listener,
            self.listener
        ])

        self.assertEqual(len(alerts), 0)

    def test_multiple_changes(self):

        alerts = self.detect([
            self.create_listener(port=7000),
            self.create_listener(
                ip="0.0.0.0",
                port=8080
            )
        ])

        self.assertEqual(len(alerts), 3)

        self.assertEqual(
            {a["severity"] for a in alerts},
            {"HIGH", "MEDIUM", "INFO"}
        )

    def test_baseline_preserved(self):

        original = deepcopy(self.baseline)

        self.detect([
            self.create_listener(port=9000)
        ])

        self.assertEqual(self.baseline, original)


if __name__ == "__main__":
    unittest.main()

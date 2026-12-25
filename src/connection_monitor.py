import argparse
import sqlite3
import psutil

from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from unittest.mock import patch

from . import database
from .connection_collector import collect_connections
from .connection_detector import ConnectionDetector


def process_connections(detector, connections, active_alerts):

    current_alerts = set()
    new_alerts = []

    for connection in connections:

        alerts = detector.detect([connection])

        for alert in alerts:

            alert_key = (
                alert["event"],
                alert["pid"],
                connection.get("create_time"),
                alert["protocol"],
                alert["local_ip"],
                alert["local_port"],
                alert["remote_ip"],
                alert["remote_port"]
            )

            if alert_key in current_alerts:
                continue

            current_alerts.add(alert_key)

            if alert_key in active_alerts:
                continue

            db_alert = {
                "event": alert["event"],
                "source": (
                    f"{alert['process']} | "
                    f"PID {alert['pid']} | "
                    f"{alert['remote_ip']} | "
                    f"Port {alert['remote_port']} | "
                    f"{alert['protocol']}"
                ),
                "severity": alert["severity"],
                "count": 1,
                "time": alert["time"]
            }

            new_alerts.append(db_alert)

    if new_alerts:

        database.save_alerts(new_alerts)

        for alert in new_alerts:

            print(
                f"[{alert['severity']}] "
                f"{alert['event']}",
                flush=True
            )

            print("Source:", alert["source"])
            print("Time:", alert["time"])
            print("-" * 60)

        print(
            "[DB] Saved alerts:",
            len(new_alerts),
            flush=True
        )

    cleared_alerts = active_alerts - current_alerts

    for key in cleared_alerts:

        print(
            f"[CLEARED] {key[0]} | "
            f"PID: {key[1]} | "
            f"Remote: {key[6]}:{key[7]}",
            flush=True
        )

    return current_alerts


def self_test():

    print("[+] Starting connection monitor self-test")

    rules = {
        "monitored_remote_ports": {
            "23": "Telnet",
            "445": "SMB",
            "3389": "Remote Desktop"
        },
        "blocked_ips": ["192.0.2.100"],
        "allowed_ips": ["192.0.2.50"],
        "ignore_loopback": True,
        "monitor_established": True,
        "monitor_syn_sent": True,
        "scan_interval": 5
    }

    with TemporaryDirectory() as folder:

        test_db = Path(folder) / "test.db"

        with (
            patch.object(database, "DB_PATH", test_db),
            patch(
                "src.connection_detector.load_rules",
                return_value=rules
            )
        ):

            database.init_db()

            detector = ConnectionDetector()

            active_alerts = set()

            connection = {
                "pid": 5001,
                "process_name": "lab_process",
                "username": "kali",
                "create_time": 1000.0,
                "protocol": "TCP",
                "family": "IPv4",
                "local_ip": "10.0.2.15",
                "local_port": 50000,
                "remote_ip": "192.0.2.10",
                "remote_port": 443,
                "status": "ESTABLISHED"
            }

            # Test 1: Normal connection

            active_alerts = process_connections(
                detector,
                [connection],
                active_alerts
            )

            if active_alerts:
                raise AssertionError("False positive")

            print("[PASS] Normal connection")

            # Test 2: Monitored remote port

            monitored = dict(
                connection,
                remote_port=23
            )

            active_alerts = process_connections(
                detector,
                [monitored],
                active_alerts
            )

            if len(active_alerts) != 1:
                raise AssertionError("Port detection failed")

            print("[PASS] Monitored port detection")

            # Test 3: Database insertion

            rows = database.get_alerts()

            if len(rows) != 1:
                raise AssertionError("Database insertion failed")

            if rows[0]["severity"] != "MEDIUM":
                raise AssertionError("Incorrect severity")

            print("[PASS] Database insertion")

            # Test 4: Duplicate prevention

            with patch.object(
                database,
                "save_alerts",
                wraps=database.save_alerts
            ) as mock_save:

                active_alerts = process_connections(
                    detector,
                    [monitored, monitored],
                    active_alerts
                )

                mock_save.assert_not_called()

            print("[PASS] Duplicate prevention")

            # Test 5: Connection clearance

            active_alerts = process_connections(
                detector,
                [],
                active_alerts
            )

            if active_alerts:
                raise AssertionError("Clearance failed")

            print("[PASS] Connection clearance")

            # Test 6: Blocklisted IP

            blocked = dict(
                connection,
                remote_ip="192.0.2.100"
            )

            active_alerts = process_connections(
                detector,
                [blocked],
                active_alerts
            )

            rows = database.get_alerts()

            if not any(
                row["severity"] == "HIGH"
                for row in rows
            ):
                raise AssertionError("Blocklist detection failed")

            print("[PASS] Blocklisted IP detection")

            # Test 7: Allowlisted IP

            allowed = dict(
                connection,
                remote_ip="192.0.2.50",
                remote_port=445
            )

            active_alerts = process_connections(
                detector,
                [allowed],
                active_alerts
            )

            if active_alerts:
                raise AssertionError("Allowlist failed")

            print("[PASS] Allowlist verification")

            # Test 8: Outbound attempt

            outbound = dict(
                connection,
                remote_port=3389,
                status="SYN_SENT"
            )

            active_alerts = process_connections(
                detector,
                [outbound],
                active_alerts
            )

            if len(active_alerts) != 1:
                raise AssertionError("Outbound detection failed")

            print("[PASS] Outbound attempt detection")

            # Test 9: PID reuse protection

            reused = dict(
                outbound,
                create_time=2000.0
            )

            with patch.object(
                database,
                "save_alerts",
                wraps=database.save_alerts
            ) as mock_save:

                active_alerts = process_connections(
                    detector,
                    [reused],
                    active_alerts
                )

                mock_save.assert_called_once()

            print("[PASS] PID reuse detection")

            # Test 10: Final database record count

            rows = database.get_alerts()

            if len(rows) != 3:
                raise AssertionError("Incorrect database count")

            print("[PASS] Database record count")

    print("\n[+] All connection monitor self-tests passed.")


def start_monitor():

    database.init_db()

    detector = ConnectionDetector()

    active_alerts = set()

    scan_interval = detector.rules.get(
        "scan_interval", 5
    )

    if not isinstance(scan_interval, (int, float)):
        raise ValueError("Invalid scan interval")

    if scan_interval < 1:
        raise ValueError("Scan interval must be at least 1")

    print("[+] ThreadWatch Network Connection Monitor")

    print(
        "[+] Monitored ports:",
        len(detector.monitored_ports)
    )

    print(
        "[+] Blocklisted IPs:",
        len(detector.blocked_ips)
    )

    print(
        "[+] Allowlisted IPs:",
        len(detector.allowed_ips)
    )

    print(
        "[+] Scan interval:",
        scan_interval,
        "seconds"
    )

    print("[+] Press Ctrl+C to stop\n")

    while True:

        try:

            connections = collect_connections()

            active_alerts = process_connections(
                detector,
                connections,
                active_alerts
            )

        except sqlite3.Error as error:

            print(
                "[ERROR] Database operation failed:",
                error,
                flush=True
            )

        except (psutil.Error, OSError) as error:

            print(
                "[ERROR] Connection monitoring failed:",
                error,
                flush=True
            )

        sleep(scan_interval)


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--self-test",
        action="store_true"
    )

    if parser.parse_args().self_test:

        self_test()

    else:

        try:

            start_monitor()

        except KeyboardInterrupt:

            print("\n[+] Connection monitor stopped.")

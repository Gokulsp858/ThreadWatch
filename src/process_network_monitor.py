import argparse
import sqlite3
import psutil

from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from unittest.mock import patch

from . import database
from .process_collector import collect_processes
from .connection_collector import collect_connections
from .process_network_detector import ProcessNetworkDetector


SCAN_INTERVAL = 5


def process_events(
    detector,
    processes,
    connections,
    active_alerts
):

    alerts = detector.detect(
        processes,
        connections
    )

    current_alerts = set()
    new_alerts = []

    for alert in alerts:

        alert_key = (
            alert["event"],
            alert["pid"],
            alert["create_time"],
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
                f"{alert['source']} | "
                f"{alert['protocol']} | "
                f"Started: {alert['create_time']}"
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

    cleared = active_alerts - current_alerts

    for key in cleared:

        print(
            f"[NO LONGER OBSERVED] {key[0]} | "
            f"PID: {key[1]}",
            flush=True
        )

    return current_alerts


def self_test():

    print("[+] Starting process network monitor self-test")

    rules = {
        "monitored_remote_ports": {},
        "blocked_ips": ["192.0.2.100"],
        "allowed_ips": [],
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

            detector = ProcessNetworkDetector()

            active = set()

            process = {
                "pid": 7001,
                "ppid": 1000,
                "name": "lab_process",
                "username": "kali",
                "exe": "/usr/bin/python3",
                "create_time": 1000.0
            }

            connection = {
                "pid": 7001,
                "create_time": 1000.0,
                "protocol": "TCP",
                "family": "IPv4",
                "local_ip": "10.0.2.15",
                "local_port": 50000,
                "remote_ip": "192.0.2.10",
                "remote_port": 443,
                "status": "ESTABLISHED"
            }

            # Test 1: Normal process

            active = process_events(
                detector,
                [process],
                [connection],
                active
            )

            if active:
                raise AssertionError("False positive")

            print("[PASS] Normal process exclusion")

            # Test 2: Suspicious process

            suspicious = dict(
                process,
                exe="/tmp/lab_process"
            )

            active = process_events(
                detector,
                [suspicious],
                [connection],
                active
            )

            if len(active) != 1:
                raise AssertionError("Correlation failed")

            print("[PASS] Suspicious process correlation")

            # Test 3: Database insertion

            rows = database.get_alerts()

            if len(rows) != 1:
                raise AssertionError("Database insertion failed")

            if rows[0]["severity"] != "HIGH":
                raise AssertionError("Incorrect severity")

            print("[PASS] Database insertion")

            # Test 4: Duplicate prevention

            with patch.object(
                database,
                "save_alerts",
                wraps=database.save_alerts
            ) as mock_save:

                active = process_events(
                    detector,
                    [suspicious],
                    [connection, connection],
                    active
                )

                mock_save.assert_not_called()

            print("[PASS] Duplicate prevention")

            # Test 5: Connection disappearance

            active = process_events(
                detector,
                [suspicious],
                [],
                active
            )

            if active:
                raise AssertionError("Clearance failed")

            print("[PASS] Connection disappearance")

            # Test 6: Blocklisted IP

            blocked = dict(
                connection,
                remote_ip="192.0.2.100"
            )

            active = process_events(
                detector,
                [process],
                [blocked],
                active
            )

            if len(active) != 1:
                raise AssertionError("Blocklist detection failed")

            print("[PASS] Blocklisted IP correlation")

            # Test 7: Suspicious listener

            listener = dict(
                connection,
                local_ip="0.0.0.0",
                local_port=8080,
                remote_ip=None,
                remote_port=None,
                status="LISTEN"
            )

            active = process_events(
                detector,
                [suspicious],
                [listener],
                active
            )

            if len(active) != 1:
                raise AssertionError("Listener detection failed")

            print("[PASS] Suspicious listening process")

            # Test 8: PID reuse protection

            mismatched = dict(
                connection,
                create_time=2000.0
            )

            active = process_events(
                detector,
                [suspicious],
                [mismatched],
                active
            )

            if active:
                raise AssertionError("PID reuse detection failed")

            print("[PASS] PID reuse protection")

            # Test 9: Root-owned suspicious process

            root_process = dict(
                suspicious,
                username="root"
            )

            active = process_events(
                detector,
                [root_process],
                [connection],
                active
            )

            if len(active) != 1:
                raise AssertionError("Root detection failed")

            print("[PASS] Root process correlation")

            # Test 10: Final database count

            rows = database.get_alerts()

            if len(rows) != 4:
                raise AssertionError("Incorrect database count")

            print("[PASS] Final database record count")

    print("\n[+] All process network monitor self-tests passed.")


def start_monitor():

    database.init_db()

    detector = ProcessNetworkDetector()

    active_alerts = set()

    print("[+] ThreadWatch Process Network Monitor")
    print("[+] Correlation: PID and creation time")
    print("[+] Duplicate prevention enabled")
    print("[+] Scan interval:", SCAN_INTERVAL, "seconds")
    print("[+] Press Ctrl+C to stop\n")

    while True:

        try:

            processes = collect_processes()

            connections = collect_connections()

            active_alerts = process_events(
                detector,
                processes,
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
                "[ERROR] Monitoring failed:",
                error,
                flush=True
            )

        sleep(SCAN_INTERVAL)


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

            print("\n[+] Process network monitor stopped.")

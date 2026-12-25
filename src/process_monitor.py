import argparse
import sqlite3

from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from unittest.mock import patch

from . import database
from .process_detector import detect_suspicious_processes


SCAN_INTERVAL = 5


def scan(active_alerts):

    alerts = detect_suspicious_processes()

    current_alerts = set()
    new_alerts = []

    for alert in alerts:

        pid = alert["pid"]
        name = alert["process"]
        created = alert.get("create_time")
        username = alert["username"]
        event = alert["event"]
        details = alert["details"]
        severity = alert["severity"]

        if created is None:
            print(
                f"[WARNING] Missing creation time for PID {pid}",
                flush=True
            )
            continue

        alert_key = (
            event,
            pid,
            created,
            details,
            severity
        )

        if alert_key in current_alerts:
            continue

        current_alerts.add(alert_key)

        if alert_key in active_alerts:
            continue

        source = (
            f"{name} | PID {pid} | "
            f"User: {username} | "
            f"{details} | "
            f"started {created}"
        )

        db_alert = {
            "event": event,
            "source": source,
            "severity": severity,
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
            print("-" * 50)

        print(
            "[DB] Saved alerts:",
            len(new_alerts),
            flush=True
        )

    cleared_alerts = active_alerts - current_alerts

    for event, pid, created, details, severity in cleared_alerts:

        print(
            f"[CLEARED] {event} | PID: {pid}",
            flush=True
        )

    return current_alerts


def self_test():

    print("[+] Starting process monitor self-test")

    with TemporaryDirectory() as folder, patch.object(
        database,
        "DB_PATH",
        Path(folder) / "test.db"
    ):

        database.init_db()

        active_alerts = set()

        process = {
            "pid": 7001,
            "ppid": 1000,
            "name": "test_program",
            "username": "kali",
            "exe": "/tmp/test_program",
            "status": "running",
            "memory_percent": 1.0,
            "create_time": 1000.0
        }

        with patch(
            "src.process_detector.collect_processes"
        ) as mock_collector:

            # Test 1: Alert insertion

            mock_collector.return_value = [process]

            active_alerts = scan(active_alerts)

            rows = database.get_alerts()

            if len(rows) != 1:
                raise AssertionError("Insertion failed")

            if rows[0]["severity"] != "MEDIUM":
                raise AssertionError("Incorrect severity")

            print("[PASS] Alert insertion")

            # Test 2: Duplicate prevention

            with patch.object(
                database,
                "save_alerts",
                wraps=database.save_alerts
            ) as mock_save:

                active_alerts = scan(active_alerts)

                mock_save.assert_not_called()

            print("[PASS] Duplicate prevention")

            # Test 3: Process termination

            mock_collector.return_value = []

            active_alerts = scan(active_alerts)

            if active_alerts:
                raise AssertionError("Process clearing failed")

            print("[PASS] Process termination")

            # Test 4: PID reuse

            reused_process = dict(
                process,
                create_time=2000.0
            )

            mock_collector.return_value = [
                reused_process
            ]

            active_alerts = scan(active_alerts)

            if len(database.get_alerts()) != 2:
                raise AssertionError("PID reuse failed")

            print("[PASS] PID reuse protection")

            # Test 5: Root execution

            root_process = dict(
                process,
                pid=7002,
                username="root",
                create_time=3000.0
            )

            mock_collector.return_value = [
                root_process
            ]

            active_alerts = scan(active_alerts)

            rows = database.get_alerts()

            if not any(
                row["severity"] == "HIGH"
                for row in rows
            ):
                raise AssertionError("Root detection failed")

            print("[PASS] Root process detection")

            # Test 6: Zombie detection

            zombie_process = dict(
                process,
                pid=7003,
                exe=None,
                status="zombie",
                create_time=4000.0
            )

            mock_collector.return_value = [
                zombie_process
            ]

            active_alerts = scan(active_alerts)

            rows = database.get_alerts()

            if not any(
                row["event"] == "Zombie Process Detected"
                and row["severity"] == "LOW"
                for row in rows
            ):
                raise AssertionError("Zombie detection failed")

            print("[PASS] Zombie process detection")

    print("\n[+] All process monitor self-tests passed.")


def start_monitor():

    database.init_db()

    active_alerts = set()

    print("[+] ThreadWatch Process Monitor")
    print("[+] Process monitoring started")
    print("[+] Scan interval:", SCAN_INTERVAL, "seconds")
    print("[+] Press Ctrl+C to stop\n")

    while True:

        try:

            active_alerts = scan(active_alerts)

        except sqlite3.Error as error:

            print(
                "[ERROR] Database operation failed:",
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

            print("\n[+] Process monitor stopped.")

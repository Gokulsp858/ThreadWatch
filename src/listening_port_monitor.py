import argparse
import sqlite3
import psutil

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from unittest.mock import patch

from . import database

from .listening_port_collector import (
    collect_listening_ports,
    classify_address
)

from .listening_port_baseline import (
    load_baseline,
    build_snapshot
)

from .listening_port_detector import (
    detect_listening_changes
)


SCAN_INTERVAL = 5


def process_changes(previous, current):

    alerts = detect_listening_changes(
        previous,
        current
    )

    if alerts:

        db_alerts = []

        for alert in alerts:

            db_alerts.append({
                "event": alert["event"],
                "source": (
                    f"{alert['source']} | "
                    f"{alert['details']}"
                ),
                "severity": alert["severity"],
                "count": alert["count"],
                "time": alert["time"]
            })

        database.save_alerts(db_alerts)

        for alert in alerts:

            print(
                f"[{alert['severity']}] "
                f"{alert['event']}",
                flush=True
            )

            print("Source:", alert["source"])
            print("Scope:", alert["scope"])
            print("Details:", alert["details"])
            print("Time:", alert["time"])

            print("-" * 60)

        print(
            "[DB] Saved alerts:",
            len(alerts),
            flush=True
        )

    return alerts


def self_test():

    print("[+] Starting listening port monitor self-test")

    with TemporaryDirectory() as folder:

        test_db = Path(folder) / "test.db"

        with patch.object(database, "DB_PATH", test_db):

            database.init_db()

            listener = {
                "pid": 5001,
                "process_name": "python",
                "username": "kali",
                "executable": "/usr/bin/python3.14",
                "create_time": 1000.0,
                "protocol": "TCP",
                "family": "IPv4",
                "local_ip": "127.0.0.1",
                "local_port": 5001,
                "status": "LISTEN",
                "scope": "LOOPBACK"
            }

            baseline = build_snapshot([listener])

            original = deepcopy(baseline)

            # Test 1: No changes

            alerts = process_changes(
                baseline,
                deepcopy(baseline)
            )

            if alerts:
                raise AssertionError("False positive")

            print("[PASS] No changes detected")

            # Test 2: New loopback listener

            new_listener = dict(
                listener,
                local_port=9000,
                pid=6001
            )

            current = build_snapshot([
                listener,
                new_listener
            ])

            alerts = process_changes(
                baseline,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("New listener detection failed")

            if alerts[0]["severity"] != "MEDIUM":
                raise AssertionError("Incorrect severity")

            print("[PASS] New listening port detection")

            # Test 3: Database insertion

            rows = database.get_alerts()

            if len(rows) != 1:
                raise AssertionError("Database insertion failed")

            print("[PASS] Database insertion")

            # Test 4: Duplicate prevention

            previous = deepcopy(current)

            with patch.object(
                database,
                "save_alerts",
                wraps=database.save_alerts
            ) as mock_save:

                alerts = process_changes(
                    previous,
                    current
                )

                mock_save.assert_not_called()

            if alerts:
                raise AssertionError("Duplicate alert")

            print("[PASS] Duplicate prevention")

            # Test 5: Listener disappearance

            current = build_snapshot([listener])

            alerts = process_changes(
                previous,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("Removal detection failed")

            if alerts[0]["severity"] != "INFO":
                raise AssertionError("Incorrect removal severity")

            print("[PASS] Listening port disappearance")

            # Test 6: PID change ignored

            restarted = dict(
                listener,
                pid=9999,
                create_time=2000.0
            )

            alerts = process_changes(
                baseline,
                build_snapshot([restarted])
            )

            if alerts:
                raise AssertionError("PID false positive")

            print("[PASS] PID change ignored")

            # Test 7: Increased network exposure

            exposed = dict(
                listener,
                local_ip="0.0.0.0",
                scope=classify_address("0.0.0.0")
            )

            alerts = process_changes(
                baseline,
                build_snapshot([exposed])
            )

            if len(alerts) != 1:
                raise AssertionError("Exposure detection failed")

            if alerts[0]["severity"] != "HIGH":
                raise AssertionError("Exposure severity failed")

            print("[PASS] Increased network exposure")

            # Test 8: Process identity change

            changed_process = dict(
                listener,
                process_name="demo_service",
                executable="/opt/demo/service"
            )

            alerts = process_changes(
                baseline,
                build_snapshot([changed_process])
            )

            if len(alerts) != 1:
                raise AssertionError("Identity detection failed")

            print("[PASS] Process identity change")

            # Test 9: Baseline preservation

            if baseline != original:
                raise AssertionError("Baseline modified")

            print("[PASS] Baseline preservation")

            # Test 10: Database record count

            rows = database.get_alerts()

            if len(rows) != 4:
                raise AssertionError("Incorrect database count")

            print("[PASS] Final database record count")

    print("\n[+] All listening port monitor self-tests passed.")


def start_monitor():

    database.init_db()

    baseline = load_baseline()

    from .monitor_state import Snapshot
    state = Snapshot("listening_ports", baseline["listeners"])
    previous = state.previous

    print("[+] ThreadWatch Listening Port Monitor")
    print("[+] Protocol: TCP")

    print(
        "[+] Baseline endpoints:",
        len(previous)
    )

    print(
        "[+] Scan interval:",
        SCAN_INTERVAL,
        "seconds"
    )

    print("[+] Press Ctrl+C to stop\n")

    while True:

        try:

            listeners = collect_listening_ports()

            current = build_snapshot(listeners)

            process_changes(
                previous,
                current
            )

            # Update snapshot after successful processing

            state.advance(current)
            previous = current

        except sqlite3.Error as error:

            print(
                "[ERROR] Database operation failed:",
                error,
                flush=True
            )

        except (psutil.Error, OSError, ValueError, KeyError) as error:

            print(
                "[ERROR] Listening port monitoring failed:",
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

            print("\n[+] Listening port monitor stopped.")

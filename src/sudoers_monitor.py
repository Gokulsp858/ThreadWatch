import argparse
import sqlite3

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from unittest.mock import patch

from . import database
from .sudoers_baseline import load_baseline
from .sudoers_collector import collect_sudoers
from .sudoers_detector import detect_sudoers_changes


SCAN_INTERVAL = 5


def process_changes(previous, current):

    alerts = detect_sudoers_changes(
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

            print("Path:", alert["source"])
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

    print("[+] Starting sudoers monitor self-test")

    with TemporaryDirectory() as folder:

        test_db = Path(folder) / "test.db"

        with patch.object(database, "DB_PATH", test_db):

            database.init_db()

            path = "/etc/sudoers.d/lab_test"

            baseline = {
                path: {
                    "path": path,
                    "name": "lab_test",
                    "type": "REGULAR",
                    "uid": 0,
                    "gid": 0,
                    "permissions": "0440",
                    "size": 100,
                    "inode": 5000,
                    "device": 100,
                    "mtime_ns": 1000000,
                    "ctime_ns": 1000000,
                    "modified": "2026-12-23T12:00:00+05:30"
                }
            }

            original = deepcopy(baseline)
            current = deepcopy(baseline)

            # Test 1: No changes

            alerts = process_changes(
                baseline,
                current
            )

            if alerts:
                raise AssertionError("False positive")

            print("[PASS] No changes detected")

            # Test 2: Permission modification

            current[path]["permissions"] = "0644"

            alerts = process_changes(
                baseline,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("Permission detection failed")

            if alerts[0]["severity"] != "HIGH":
                raise AssertionError("Incorrect severity")

            print("[PASS] Permission modification")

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

            # Test 5: Ownership modification

            current[path]["uid"] = 1000

            alerts = process_changes(
                previous,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("Ownership detection failed")

            print("[PASS] Ownership modification")

            # Test 6: File replacement

            previous = deepcopy(current)

            current[path]["inode"] = 9000

            alerts = process_changes(
                previous,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("Replacement detection failed")

            if alerts[0]["event"] != "Sudoers File Replaced":
                raise AssertionError("Incorrect event")

            print("[PASS] File replacement")

            # Test 7: File modification

            previous = deepcopy(current)

            current[path]["size"] = 250
            current[path]["mtime_ns"] = 3000000

            alerts = process_changes(
                previous,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("Modification detection failed")

            print("[PASS] File modification")

            # Test 8: File deletion

            previous = deepcopy(current)

            del current[path]

            alerts = process_changes(
                previous,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("Deletion detection failed")

            print("[PASS] Configuration deletion")

            # Test 9: Baseline preservation

            if baseline != original:
                raise AssertionError("Baseline modified")

            print("[PASS] Baseline preservation")

            # Test 10: Database count

            rows = database.get_alerts()

            if len(rows) != 5:
                raise AssertionError("Incorrect record count")

            print("[PASS] Final database record count")

    print("\n[+] All sudoers monitor self-tests passed.")


def start_monitor():

    database.init_db()

    baseline = load_baseline()

    from .monitor_state import Snapshot
    state = Snapshot("sudoers", baseline["files"])
    previous = state.previous

    print("[+] ThreadWatch Sudoers Integrity Monitor")
    print("[+] Monitoring mode: Metadata")

    print(
        "[+] Baseline paths:",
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

            current = collect_sudoers()

            process_changes(
                previous,
                current
            )

            # Advance after successful processing

            state.advance(current)
            previous = current

        except sqlite3.Error as error:

            print(
                "[ERROR] Database operation failed:",
                error,
                flush=True
            )

        except (OSError, ValueError, KeyError) as error:

            print(
                "[ERROR] Sudoers monitoring failed:",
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

            print("\n[+] Sudoers monitor stopped.")

import argparse
import sqlite3

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from unittest.mock import patch

from . import database
from .group_baseline import load_baseline
from .group_collector import collect_groups
from .group_detector import detect_group_changes


SCAN_INTERVAL = 5


def process_changes(previous, current):

    alerts = detect_group_changes(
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

    print("[+] Starting group monitor self-test")

    with TemporaryDirectory() as folder:

        test_db = Path(folder) / "test.db"

        with patch.object(database, "DB_PATH", test_db):

            database.init_db()

            baseline = {
                "sudo": {
                    "name": "sudo",
                    "gid": 27,
                    "primary_members": [],
                    "supplementary_members": ["kali"],
                    "members": ["kali"],
                    "privileged": True,
                    "severity": "HIGH"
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

            # Test 2: Privileged membership addition

            current["sudo"]["members"].append(
                "demo_user"
            )

            current["sudo"]["supplementary_members"].append(
                "demo_user"
            )

            alerts = process_changes(
                baseline,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("Addition detection failed")

            if alerts[0]["severity"] != "HIGH":
                raise AssertionError("Incorrect severity")

            print("[PASS] Privileged membership addition")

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

            # Test 5: Membership removal

            current["sudo"]["members"].remove(
                "demo_user"
            )

            current["sudo"]["supplementary_members"].remove(
                "demo_user"
            )

            alerts = process_changes(
                previous,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("Removal detection failed")

            if alerts[0]["severity"] != "MEDIUM":
                raise AssertionError("Incorrect severity")

            print("[PASS] Membership removal")

            # Test 6: GID modification

            previous = deepcopy(current)

            current["sudo"]["gid"] = 999

            alerts = process_changes(
                previous,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("GID detection failed")

            if alerts[0]["severity"] != "HIGH":
                raise AssertionError("GID severity failed")

            print("[PASS] GID modification")

            # Test 7: Sensitive group deletion

            previous = deepcopy(current)

            del current["sudo"]

            alerts = process_changes(
                previous,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("Group deletion failed")

            if alerts[0]["event"] != "Sensitive Group Deleted":
                raise AssertionError("Incorrect event")

            print("[PASS] Sensitive group deletion")

            # Test 8: Baseline preservation

            if baseline != original:
                raise AssertionError("Baseline modified")

            print("[PASS] Baseline preservation")

            # Test 9: Database record count

            rows = database.get_alerts()

            if len(rows) != 4:
                raise AssertionError("Incorrect record count")

            print("[PASS] Final database record count")

    print("\n[+] All group monitor self-tests passed.")


def start_monitor():

    database.init_db()

    baseline = load_baseline()

    from .monitor_state import Snapshot
    state = Snapshot("groups", baseline["groups"])
    previous = state.previous

    print("[+] ThreadWatch Privileged Group Monitor")
    print("[+] Source: /etc/group and /etc/passwd")

    print(
        "[+] Baseline groups:",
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

            current = collect_groups()

            process_changes(
                previous,
                current
            )

            # Advance snapshot after successful processing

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
                "[ERROR] Group monitoring failed:",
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

            print("\n[+] Group monitor stopped.")

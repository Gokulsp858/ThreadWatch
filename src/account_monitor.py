import argparse
import sqlite3

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from unittest.mock import patch

from . import database
from .account_baseline import load_baseline
from .account_collector import collect_accounts
from .account_detector import detect_account_changes


SCAN_INTERVAL = 5


def process_changes(previous, current):

    alerts = detect_account_changes(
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

            print("User:", alert["source"])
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

    print("[+] Starting account monitor self-test")

    with TemporaryDirectory() as folder:

        test_db = Path(folder) / "test.db"

        with patch.object(database, "DB_PATH", test_db):

            database.init_db()

            baseline = {
                "kali": {
                    "username": "kali",
                    "uid": 1000,
                    "gid": 1000,
                    "home": "/home/kali",
                    "shell": "/usr/bin/zsh",
                    "account_type": "REGULAR"
                }
            }

            original = deepcopy(baseline)

            # Test 1: No changes

            current = deepcopy(baseline)

            alerts = process_changes(
                baseline,
                current
            )

            if alerts:
                raise AssertionError("False positive")

            print("[PASS] No changes detected")

            # Test 2: New account

            current["demo_user"] = {
                "username": "demo_user",
                "uid": 1500,
                "gid": 1500,
                "home": "/home/demo_user",
                "shell": "/bin/bash",
                "account_type": "REGULAR"
            }

            alerts = process_changes(
                baseline,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("Creation detection failed")

            if alerts[0]["severity"] != "MEDIUM":
                raise AssertionError("Incorrect severity")

            print("[PASS] Account creation detection")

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

            # Test 5: UID 0 escalation

            current["demo_user"]["uid"] = 0
            current["demo_user"]["account_type"] = "PRIVILEGED"

            alerts = process_changes(
                previous,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("UID change not detected")

            if alerts[0]["severity"] != "HIGH":
                raise AssertionError("UID 0 severity failed")

            print("[PASS] UID 0 escalation detection")

            # Test 6: Account deletion

            previous = deepcopy(current)

            del current["demo_user"]

            alerts = process_changes(
                previous,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("Deletion detection failed")

            if alerts[0]["event"] != "User Account Deleted":
                raise AssertionError("Incorrect deletion event")

            print("[PASS] Account deletion detection")

            # Test 7: Shell modification

            previous = deepcopy(current)

            current["kali"]["shell"] = "/bin/bash"

            alerts = process_changes(
                previous,
                current
            )

            if len(alerts) != 1:
                raise AssertionError("Shell detection failed")

            if alerts[0]["event"] != "Login Shell Modified":
                raise AssertionError("Incorrect shell event")

            print("[PASS] Shell modification detection")

            # Test 8: Baseline preservation

            if baseline != original:
                raise AssertionError("Baseline modified")

            print("[PASS] Baseline preservation")

            rows = database.get_alerts()

            if len(rows) != 4:
                raise AssertionError("Unexpected database count")

            print("[PASS] Final database record count")

    print("\n[+] All account monitor self-tests passed.")


def start_monitor():

    database.init_db()

    baseline = load_baseline()

    from .monitor_state import Snapshot
    state = Snapshot("accounts", baseline["accounts"])
    previous = state.previous

    print("[+] ThreadWatch Account Monitor")
    print("[+] Source: /etc/passwd")

    print(
        "[+] Baseline accounts:",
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

            current = collect_accounts()

            process_changes(
                previous,
                current
            )

            # Advance only after successful processing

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
                "[ERROR] Account monitoring failed:",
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

            print("\n[+] Account monitor stopped.")

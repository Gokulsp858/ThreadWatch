import argparse
import sqlite3
import subprocess

from pathlib import Path
from time import sleep
from tempfile import TemporaryDirectory
from unittest.mock import patch

from . import database
from .privilege_collector import collect_privilege_events
from .privilege_detector import PrivilegeDetector


BASE_DIR = Path(__file__).resolve().parent.parent

CURSOR_FILE = BASE_DIR / "logs" / "privilege.cursor"

SCAN_INTERVAL = 5


def load_cursor():

    if CURSOR_FILE.exists():

        cursor = CURSOR_FILE.read_text(
            encoding="utf-8"
        ).strip()

        return cursor or None

    return None


def save_cursor(cursor):

    CURSOR_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temp_file = CURSOR_FILE.with_suffix(".tmp")

    temp_file.write_text(
        cursor,
        encoding="utf-8"
    )

    temp_file.replace(CURSOR_FILE)


def process_events(detector, events):

    alerts = detector.detect(events)

    if alerts:

        database.save_alerts(alerts)

        for alert in alerts:

            print(
                f"[{alert['severity']}] "
                f"{alert['event']}",
                flush=True
            )

            print("Source:", alert["source"])
            print("Count:", alert["count"])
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

    print("[+] Starting privilege monitor self-test")

    with TemporaryDirectory() as folder:

        test_db = Path(folder) / "test.db"
        test_cursor = Path(folder) / "test.cursor"

        with (
            patch.object(database, "DB_PATH", test_db),
            patch(
                __name__ + ".CURSOR_FILE",
                test_cursor
            )
        ):

            database.init_db()

            detector = PrivilegeDetector()

            events = []

            for index in range(3):

                event = {
                    "time": (
                        f"2026-12-23T12:00:"
                        f"{index * 10:02d}+05:30"
                    ),
                    "hostname": "kali",
                    "pid": 8001,
                    "boot_id": "test_boot",
                    "cursor": f"cursor_{index}",
                    "message": (
                        "kali : 1 incorrect password "
                        "attempt ; TTY=pts/0"
                    )
                }

                events.append(event)

            # Test 1: Failure detection

            alerts = process_events(
                detector,
                events
            )

            if len(alerts) != 1:
                raise AssertionError("Detection failed")

            print("[PASS] Failure detection")

            # Test 2: Database insertion

            rows = database.get_alerts()

            if len(rows) != 1:
                raise AssertionError("Insertion failed")

            if rows[0]["count"] != 3:
                raise AssertionError("Incorrect count")

            if rows[0]["severity"] != "MEDIUM":
                raise AssertionError("Incorrect severity")

            print("[PASS] Database insertion")

            # Test 3: Duplicate prevention

            duplicate_alerts = process_events(
                detector,
                events
            )

            if duplicate_alerts:
                raise AssertionError("Duplicate detected")

            print("[PASS] Duplicate prevention")

            # Test 4: Cursor persistence

            save_cursor(events[-1]["cursor"])

            if load_cursor() != "cursor_2":
                raise AssertionError("Cursor saving failed")

            print("[PASS] Cursor persistence")

            # Test 5: Normal sudo activity

            normal_event = {
                "time": "2026-12-23T12:02:00+05:30",
                "hostname": "kali",
                "pid": 8002,
                "boot_id": "test_boot",
                "cursor": "cursor_3",
                "message": (
                    "kali : TTY=pts/0 ; "
                    "USER=root ; COMMAND=/usr/bin/apt update"
                )
            }

            normal_alerts = process_events(
                detector,
                [normal_event]
            )

            if normal_alerts:
                raise AssertionError("False positive")

            print("[PASS] Normal sudo exclusion")

    print("\n[+] All privilege monitor self-tests passed.")


def start_monitor():

    database.init_db()

    detector = PrivilegeDetector()

    cursor = load_cursor()

    print("[+] ThreadWatch Privilege Monitor")
    print("[+] Log source: systemd journal")
    print("[+] Scan interval:", SCAN_INTERVAL, "seconds")
    print("[+] Press Ctrl+C to stop\n")

    # Start from the latest event on first launch

    if cursor is None:

        events = collect_privilege_events(limit=1)

        if events:

            cursor = events[-1]["cursor"]
            save_cursor(cursor)

        print("[+] Monitoring new sudo events")

    else:

        print("[+] Resuming from saved journal cursor")

    while True:

        try:

            events = collect_privilege_events(
                limit=100,
                after_cursor=cursor
            )

            if events:

                import copy

                # Preserve detector state until saving succeeds

                candidate = copy.deepcopy(detector)

                process_events(candidate, events)

                new_cursor = events[-1]["cursor"]

                save_cursor(new_cursor)

                detector = candidate
                cursor = new_cursor

        except subprocess.CalledProcessError as error:

            print(
                "[ERROR] Journal collection failed:",
                error.stderr,
                flush=True
            )

        except subprocess.TimeoutExpired:

            print(
                "[ERROR] Journal collection timed out",
                flush=True
            )

        except sqlite3.Error as error:

            print(
                "[ERROR] Database operation failed:",
                error,
                flush=True
            )

        except OSError as error:

            print(
                "[ERROR] File operation failed:",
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

            print("\n[+] Privilege monitor stopped.")

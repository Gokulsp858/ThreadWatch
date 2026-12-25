import argparse
import sqlite3
import subprocess

from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from unittest.mock import patch

from . import database
from .root_session_collector import collect_root_sessions
from .root_session_detector import RootSessionDetector


BASE_DIR = Path(__file__).resolve().parent.parent

CURSOR_FILE = BASE_DIR / "logs" / "root_session.cursor"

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

    unique_events = []
    seen_cursors = set()

    for event in events:

        cursor = event.get("cursor")

        if not cursor or cursor in seen_cursors:
            continue

        seen_cursors.add(cursor)
        unique_events.append(event)

    alerts = detector.detect(unique_events)

    if alerts:

        database.save_alerts(alerts)

        for alert in alerts:

            print(
                f"[{alert['severity']}] "
                f"{alert['event']}",
                flush=True
            )

            print("Source:", alert["source"])
            print("User:", alert["username"])
            print("Service:", alert["service"])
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

    print("[+] Starting root session monitor self-test")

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

            detector = RootSessionDetector()

            # Test 1: Unexpected administrator

            event = {
                "time": "2026-12-23T12:00:00+05:30",
                "hostname": "kali",
                "cursor": "root-test-001",
                "service": "sudo",
                "message": (
                    "pam_unix(sudo:session): "
                    "session opened for user root(uid=0) "
                    "by test_user(uid=1005)"
                )
            }

            alerts = process_events(
                detector,
                [event]
            )

            if len(alerts) != 1:
                raise AssertionError("Detection failed")

            if alerts[0]["severity"] != "HIGH":
                raise AssertionError("Incorrect severity")

            print("[PASS] Unexpected root session")

            # Test 2: Database insertion

            rows = database.get_alerts()

            if len(rows) != 1:
                raise AssertionError("Database failed")

            print("[PASS] Database insertion")

            # Test 3: Duplicate prevention

            alerts = process_events(
                detector,
                [event, event, event]
            )

            if len(alerts) != 1:
                raise AssertionError("Duplicate prevention failed")

            if len(database.get_alerts()) != 1:
                raise AssertionError("Duplicate database record")

            print("[PASS] Duplicate prevention")

            # Test 4: After-hours access

            night_event = {
                "time": "2026-12-23T23:00:00+05:30",
                "hostname": "kali",
                "cursor": "root-test-002",
                "service": "sudo",
                "message": (
                    "pam_unix(sudo:session): "
                    "session opened for user root(uid=0) "
                    "by kali(uid=1000)"
                )
            }

            alerts = process_events(
                detector,
                [night_event]
            )

            if len(alerts) != 1:
                raise AssertionError("After-hours detection failed")

            if alerts[0]["severity"] != "MEDIUM":
                raise AssertionError("Incorrect severity")

            print("[PASS] After-hours detection")

            # Test 5: Direct root login

            login_event = {
                "time": "2026-12-23T12:10:00+05:30",
                "hostname": "kali",
                "cursor": "root-test-003",
                "service": "sshd",
                "message": (
                    "pam_unix(sshd:session): "
                    "session opened for user root(uid=0) "
                    "by (uid=0)"
                )
            }

            alerts = process_events(
                detector,
                [login_event]
            )

            if len(alerts) != 1:
                raise AssertionError("Root login detection failed")

            if alerts[0]["event"] != "Direct Root Login":
                raise AssertionError("Incorrect event")

            print("[PASS] Direct root login detection")

            # Test 6: CRON exclusion

            cron_event = {
                "time": "2026-12-23T02:00:00+05:30",
                "hostname": "kali",
                "cursor": "root-test-004",
                "service": "cron",
                "message": (
                    "pam_unix(cron:session): "
                    "session opened for user root(uid=0) "
                    "by root(uid=0)"
                )
            }

            alerts = process_events(
                detector,
                [cron_event]
            )

            if alerts:
                raise AssertionError("CRON false positive")

            print("[PASS] CRON exclusion")

            # Test 7: Cursor persistence

            save_cursor("root-test-004")

            if load_cursor() != "root-test-004":
                raise AssertionError("Cursor persistence failed")

            print("[PASS] Cursor persistence")

    print("\n[+] All root session monitor self-tests passed.")


def start_monitor():

    database.init_db()

    detector = RootSessionDetector()

    cursor = load_cursor()

    print("[+] ThreadWatch Root Session Monitor")
    print("[+] Scan interval:", SCAN_INTERVAL, "seconds")
    print("[+] Press Ctrl+C to stop\n")

    if cursor is None:

        events = collect_root_sessions(limit=1)

        if events:

            cursor = events[-1]["cursor"]
            save_cursor(cursor)

        print("[+] Monitoring new root sessions")

    else:

        print("[+] Resuming from saved journal cursor")

    while True:

        try:

            events = collect_root_sessions(
                limit=100,
                after_cursor=cursor
            )

            if events:

                process_events(detector, events)

                new_cursor = events[-1]["cursor"]

                save_cursor(new_cursor)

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

            print("\n[+] Root session monitor stopped.")

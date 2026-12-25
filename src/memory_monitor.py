import argparse
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
from unittest.mock import patch

from . import database
from .memory_detector import MemoryDetector, SCAN_INTERVAL
from .process_collector import collect_processes


def scan(detector, processes):

    alerts = detector.detect(processes)

    if not alerts:
        return []

    starts = {
        p["pid"]: p["create_time"]
        for p in processes
        if p.get("create_time") is not None
    }

    rows = []

    for alert in alerts:

        pid = alert["pid"]

        source = (
            f"{alert['process']} | PID {pid} | "
            f"started {starts[pid]}"
        )

        rows.append(dict(alert, source=source))

    # Retry failed database operations
    for attempt in range(3):

        try:

            database.save_alerts(rows)
            return rows

        except sqlite3.OperationalError as error:

            if attempt == 2:
                raise

            print(
                f"Database error: {error}. Retrying...",
                flush=True
            )

            sleep(2)


def self_test():

    with TemporaryDirectory() as folder, patch.object(
        database, "DB_PATH", Path(folder) / "test.db"
    ):

        database.init_db()

        detector = MemoryDetector()

        process = {
            "pid": 6001,
            "name": "demo",
            "create_time": 1000.0
        }

        readings = [21, 22, 23, 24, 5, 21, 22, 23]
        expected = [0, 0, 1, 0, 0, 0, 0, 1]

        for memory, expected_count in zip(
            readings, expected
        ):

            rows = scan(
                detector,
                [dict(process, memory_percent=memory)]
            )

            if len(rows) != expected_count:

                raise AssertionError(
                    f"Unexpected alert count at {memory}%"
                )

        row, = database.get_alerts()

        expected_fields = {
            "event": "Sustained High Memory Usage",
            "source": "demo | PID 6001 | started 1000.0",
            "severity": "MEDIUM",
            "count": 3,
            "status": "New"
        }

        if any(
            row[k] != v
            for k, v in expected_fields.items()
        ):
            raise AssertionError(row)

        # Test PID reuse
        for _ in range(3):

            scan(
                detector,
                [
                    dict(
                        process,
                        create_time=2000.0,
                        memory_percent=25
                    )
                ]
            )

        if len(database.get_alerts()) != 2:

            raise AssertionError(
                "Reused PID merged with previous process"
            )

    print(
        "PASS: memory alerts, deduplication "
        "and PID reuse (temporary database)"
    )


def start_monitor():

    database.init_db()

    detector = MemoryDetector()

    print(
        "Memory monitor running. Press Ctrl+C to stop.",
        flush=True
    )

    while True:

        processes = collect_processes()

        rows = scan(detector, processes)

        for row in rows:

            print(
                f"[DB] {row['event']} | "
                f"{row['source']} | "
                f"{row['details']}",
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

            print("\nMemory monitor stopped.")

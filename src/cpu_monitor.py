"""Run from the project root with python -m src.cpu_monitor."""
import argparse
import sqlite3
from tempfile import TemporaryDirectory
from pathlib import Path
from time import sleep

from . import database


def store(alerts, processes):
    starts = {p["pid"]: p["create_time"] for p in processes}
    rows = []
    for a in alerts:
        pid = a["pid"]
        source = f"{a['process']} | PID {pid} | started {starts[pid]}"
        rows.append(dict(a, source=source))
    if rows:
        database.save_alerts(rows)
    return rows


def self_test():
    original = database.DB_PATH
    try:
        with TemporaryDirectory() as folder:
            database.DB_PATH = Path(folder) / "test.db"
            database.init_db()
            processes = [{"pid": 42, "create_time": 1000.0}]
            alert = dict(event="Sustained High CPU Usage", process="demo",
                         pid=42, severity="MEDIUM", count=3,
                         time="2026-01-01T00:00:00+00:00")
            store([alert], processes)
            later = dict(alert, time="2026-01-01T00:01:00+00:00")
            store([later], processes)
            row, = database.get_alerts()
            if (row["first_seen"], row["last_seen"], row["count"], row["status"]) != (
                    alert["time"], later["time"], 3, "New"):
                raise RuntimeError("Unexpected database update")
            processes[0]["create_time"] = 2000.0
            store([later], processes)
            if len(database.get_alerts()) != 2:
                raise RuntimeError("Reused PID merged incorrectly")
            print("PASS: insert, update and PID reuse (temporary database)")
    finally:
        database.DB_PATH = original


def start_monitor():
    from .cpu_detector import CPUDetector, SCAN_INTERVAL
    from .process_collector import collect_processes

    database.init_db()
    detector = CPUDetector()
    print("CPU monitor running. Press Ctrl+C to stop.", flush=True)
    while True:
        processes = collect_processes()
        alerts = detector.detect(processes)
        if alerts:
            # Retry the same batch before advancing the detector.
            for attempt in range(3):
                try:
                    rows = store(alerts, processes)
                    break
                except sqlite3.OperationalError as error:
                    if attempt == 2:
                        raise
                    print(f"Database error: {error}. Retrying...", flush=True)
                    sleep(2)
            for row in rows:
                print(f"[DB] {row['event']} | {row['source']} | {row['details']}",
                      flush=True)
        sleep(SCAN_INTERVAL)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    if parser.parse_args().self_test:
        self_test()
    else:
        try:
            start_monitor()
        except KeyboardInterrupt:
            print("\nCPU monitor stopped.")

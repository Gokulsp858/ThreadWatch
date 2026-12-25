import sqlite3
from pathlib import Path
from .event_generator import (
    generate_alert,
    generate_initial_alerts
)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "demo.db"

MAX_ALERTS = 100


def get_connection():

    conn = sqlite3.connect(
        DB_PATH,
        timeout=10
    )

    conn.row_factory = sqlite3.Row

    return conn


def init_db():

    with get_connection() as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event TEXT NOT NULL,
                source TEXT NOT NULL,
                severity TEXT NOT NULL,
                count INTEGER NOT NULL,
                status TEXT DEFAULT 'New',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS simulation (
                id INTEGER PRIMARY KEY,
                last_generated INTEGER NOT NULL
            )
        """)

        conn.execute("""
            INSERT OR IGNORE INTO simulation
            (id, last_generated)
            VALUES (1, CAST(strftime('%s','now') AS INTEGER))
        """)

        total = conn.execute(
            "SELECT COUNT(*) FROM alerts"
        ).fetchone()[0]

        if total == 0:

            for alert in generate_initial_alerts():
                insert_alert(conn, alert)


def insert_alert(conn, alert):

    conn.execute("""
        INSERT INTO alerts (
            event,
            source,
            severity,
            count,
            status,
            first_seen,
            last_seen
        )
        VALUES (?, ?, ?, ?, 'New', ?, ?)
    """, (
        alert["event"],
        alert["source"],
        alert["severity"],
        alert["count"],
        alert["time"],
        alert["time"]
    ))


def generate_live_alert():

    with get_connection() as conn:

        result = conn.execute("""
            UPDATE simulation
            SET last_generated =
                CAST(strftime('%s','now') AS INTEGER)
            WHERE id = 1
            AND (
                CAST(strftime('%s','now') AS INTEGER)
                - last_generated
            ) >= 10
        """)

        if result.rowcount == 0:
            return False

        alert = generate_alert()

        insert_alert(conn, alert)

        conn.execute("""
            DELETE FROM alerts
            WHERE id NOT IN (
                SELECT id FROM alerts
                ORDER BY id DESC
                LIMIT ?
            )
        """, (MAX_ALERTS,))

        return True


def get_alerts():

    with get_connection() as conn:

        rows = conn.execute("""
            SELECT *
            FROM alerts
            ORDER BY id DESC
        """).fetchall()

        return [dict(row) for row in rows]


def main():

    print("[+] ThreadWatch Demo Database")
    print("[+] Mode: SIMULATION")
    print("[+] Database:", DB_PATH)

    init_db()

    alerts = get_alerts()

    print("[+] Total demo alerts:", len(alerts))
    print("[+] Maximum alerts:", MAX_ALERTS)

    for alert in alerts[:5]:

        print("-" * 55)
        print("ID:", alert["id"])
        print("Event:", alert["event"])
        print("Source:", alert["source"])
        print("Severity:", alert["severity"])
        print("Status:", alert["status"])

    print("\n[PASS] Demo database initialized")


if __name__ == "__main__":
    main()

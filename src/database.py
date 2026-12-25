
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "soc.db"

FAILED_EVENTS = (
    "Failed SSH login attempts",
    "Repeated failed SSH login attempts",
    "Successful login after repeated failures"
)


def get_connection():
    conn = sqlite3.connect(DB_PATH)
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
                last_seen TEXT NOT NULL,
                UNIQUE(event, source)
            )
        """)


def save_alerts(alerts):
    with get_connection() as conn:

        for alert in alerts:

            event = alert["event"]
            source = alert["source"]
            severity = alert["severity"]
            count = alert["count"]
            timestamp = alert["time"]

            # Correlate failed SSH login incidents
            if source != "Multiple IPs" and event in FAILED_EVENTS:

                existing = conn.execute("""
                    SELECT id, status, first_seen, last_seen
                    FROM alerts
                    WHERE source = ?
                    AND event IN (?, ?, ?)
                    ORDER BY last_seen DESC, id DESC
                    LIMIT 1
                """, (source, *FAILED_EVENTS)).fetchone()

                if existing:

                    # Delete duplicate records before changing event name
                    conn.execute("""
                        DELETE FROM alerts
                        WHERE source = ?
                        AND event IN (?, ?, ?)
                        AND id != ?
                    """, (
                        source,
                        *FAILED_EVENTS,
                        existing["id"]
                    ))

                    # Update the existing incident
                    conn.execute("""
                        UPDATE alerts
                        SET event = ?,
                            severity = ?,
                            count = ?,
                            last_seen = ?
                        WHERE id = ?
                    """, (
                        event,
                        severity,
                        count,
                        timestamp,
                        existing["id"]
                    ))

                    continue

            # Insert or update normal alerts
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

                ON CONFLICT(event, source)
                DO UPDATE SET
                    severity = excluded.severity,
                    count = excluded.count,
                    last_seen = excluded.last_seen
            """, (
                event,
                source,
                severity,
                count,
                timestamp,
                timestamp
            ))


def get_alerts():
    with get_connection() as conn:

        rows = conn.execute("""
            SELECT *
            FROM alerts
            ORDER BY last_seen DESC
        """).fetchall()

        return [dict(row) for row in rows]


def update_alert_status(alert_id, new_status):

    allowed_statuses = [
        "New",
        "Investigating",
        "Resolved"
    ]

    if new_status not in allowed_statuses:
        return False

    with get_connection() as conn:

        cursor = conn.execute("""
            UPDATE alerts
            SET status = ?
            WHERE id = ?
        """, (new_status, alert_id))

        return cursor.rowcount > 0


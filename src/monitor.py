
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

try:
    from .database import init_db, save_alerts
except ImportError:
    from database import init_db, save_alerts


AUTH_LOG = Path("/var/log/auth.log")
POLL_INTERVAL = 2
WINDOW_MINUTES = 5

AUTH_PATTERN = re.compile(
    r"(?P<event>Failed password|Accepted password)"
    r" for .*? from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)

events = defaultdict(deque)
last_reported = {}


def parse_log_line(line):
    match = AUTH_PATTERN.search(line)

    if not match:
        return None

    try:
        timestamp = datetime.fromisoformat(line.split()[0])

        if timestamp.tzinfo:
            timestamp = timestamp.astimezone().replace(tzinfo=None)

        return {
            "event": match.group("event"),
            "source": match.group("ip"),
            "time": timestamp
        }

    except (ValueError, IndexError):
        return None


def process_event(record):
    ip = record["source"]
    now = record["time"]

    events[ip].append(record)

    cutoff = now - timedelta(minutes=WINDOW_MINUTES)

    # Remove expired events from all IP windows
    for source_ip in list(events):
        while events[source_ip] and events[source_ip][0]["time"] < cutoff:
            events[source_ip].popleft()

        if not events[source_ip]:
            del events[source_ip]

    ip_events = list(events[ip])

    failures = [
        item for item in ip_events
        if item["event"] == "Failed password"
    ]

    successes = [
        item for item in ip_events
        if item["event"] == "Accepted password"
    ]

    alerts = []

    if len(failures) >= 3:
        latest_failure = max(item["time"] for item in failures)

        if any(item["time"] > latest_failure for item in successes):
            message = "Successful login after repeated failures"
        else:
            message = "Repeated failed SSH login attempts"

        severity = "HIGH"
        count = len(failures)

    elif failures:
        message = "Failed SSH login attempts"
        severity = "LOW"
        count = len(failures)

    elif successes:
        message = "Successful SSH login"
        severity = "INFO"
        count = len(successes)

    else:
        return

    # Save one current alert state for this event and source
    alert = {
        "event": message,
        "source": ip,
        "severity": severity,
        "count": count,
        "time": now.strftime("%Y-%m-%d %H:%M:%S")
    }

    alerts.append(alert)

    # Save the alert only when its severity or count changes
    alert_key = (message, ip)
    current_state = (severity, count)

    if last_reported.get(alert_key) != current_state:
        save_alerts(alerts)

        print(
            f"[{severity}] {message} | "
            f"Source: {ip} | Count: {count}",
            flush=True
        )

        last_reported[alert_key] = current_state


def monitor_auth_log():
    init_db()

    print("[+] Mini SOC monitor started", flush=True)
    print(f"[+] Monitoring: {AUTH_LOG}", flush=True)

    with AUTH_LOG.open(
        "r",
        encoding="utf-8",
        errors="replace"
    ) as log_file:

        # Ignore old entries at startup
        log_file.seek(0, 2)

        while True:
            line = log_file.readline()

            if not line:
                time.sleep(POLL_INTERVAL)
                continue

            record = parse_log_line(line)

            if record:
                process_event(record)


if __name__ == "__main__":
    try:
        monitor_auth_log()
    except PermissionError:
        print("[-] Permission denied. Run with sudo.")
    except KeyboardInterrupt:
        print("\n[+] Mini SOC monitor stopped.")


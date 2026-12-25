
from collections import defaultdict
from pathlib import Path
from datetime import datetime, timedelta
import re

BASE_DIR = Path(__file__).resolve().parent.parent

SAMPLE_LOG = BASE_DIR / "logs" / "sample_auth.log"
AUTH_LOG = Path("/var/log/auth.log")

# Pattern for synthetic sample logs
SAMPLE_PATTERN = re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2}).*?"
    r"(?P<event>Failed password|Accepted password)"
    r" for .*? from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)

# Pattern for real Kali authentication logs
AUTH_PATTERN = re.compile(
    r"(?P<event>Failed password|Accepted password)"
    r" for .*? from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def parse_timestamp(line, sample=False):
    try:
        if sample:
            match = SAMPLE_PATTERN.search(line)

            if not match:
                return None

            now = datetime.now()

            return datetime.strptime(
                f"{match.group('month')} {match.group('day')} "
                f"{now.year} {match.group('time')}",
                "%b %d %Y %H:%M:%S"
            )

        timestamp_text = line.split()[0]
        timestamp = datetime.fromisoformat(timestamp_text)

        if timestamp.tzinfo is not None:
            timestamp = timestamp.astimezone().replace(tzinfo=None)

        return timestamp

    except (ValueError, IndexError):
        return None


def read_log_file(file_path, sample=False):
    events = []

    try:
        with file_path.open("r", encoding="utf-8", errors="replace") as file:
            for line in file:
                pattern = SAMPLE_PATTERN if sample else AUTH_PATTERN
                match = pattern.search(line)

                if not match:
                    continue

                timestamp = parse_timestamp(line, sample)

                if timestamp is None:
                    continue

                events.append({
                    "event": match.group("event"),
                    "source": match.group("ip"),
                    "time": timestamp
                })

    except FileNotFoundError:
        print(f"Log file not found: {file_path}")

    except PermissionError:
        print(f"Permission denied: {file_path}")

    return events


def detect_security_events():
    now = datetime.now()
    cutoff = now - timedelta(minutes=5)

    # Read both synthetic and real authentication logs
    records = read_log_file(SAMPLE_LOG, sample=True)
    records.extend(read_log_file(AUTH_LOG, sample=False))

    events = defaultdict(list)

    # Keep only events from the last five minutes
    for record in records:
        if cutoff <= record["time"] <= now:
            events[record["source"]].append(record)

    alerts = []
    suspicious_ips = []

    for ip, ip_records in events.items():

        failures = [
            r for r in ip_records
            if r["event"] == "Failed password"
        ]

        successes = [
            r for r in ip_records
            if r["event"] == "Accepted password"
        ]

        if failures:
            suspicious_ips.append(ip)

        if len(failures) >= 3:

            message = "Repeated failed SSH login attempts"

            latest_failure = max(r["time"] for r in failures)

            if any(s["time"] > latest_failure for s in successes):
                message = "Successful login after repeated failures"

            alerts.append({
                "event": message,
                "source": ip,
                "severity": "HIGH",
                "count": len(failures),
                "status": "New",
                "time": now.strftime("%Y-%m-%d %H:%M:%S")
            })

        elif failures:

            alerts.append({
                "event": "Failed SSH login attempts",
                "source": ip,
                "severity": "LOW",
                "count": len(failures),
                "status": "New",
                "time": now.strftime("%Y-%m-%d %H:%M:%S")
            })

        # Record normal successful SSH logins as informational events
        if successes and len(failures) < 3:

            alerts.append({
                "event": "Successful SSH login",
                "source": ip,
                "severity": "INFO",
                "count": len(successes),
                "status": "New",
                "time": now.strftime("%Y-%m-%d %H:%M:%S")
            })

    # Detect failed login attempts from multiple IP addresses
    if len(suspicious_ips) >= 3:

        total_failures = sum(
            1
            for ip_records in events.values()
            for record in ip_records
            if record["event"] == "Failed password"
        )

        alerts.append({
            "event": "Multiple suspicious source IPs detected",
            "source": "Multiple IPs",
            "severity": "MEDIUM",
            "count": total_failures,
            "status": "New",
            "time": now.strftime("%Y-%m-%d %H:%M:%S")
        })

    return alerts


if __name__ == "__main__":
    for alert in detect_security_events():
        print(alert)


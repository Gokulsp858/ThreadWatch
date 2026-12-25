import re

from collections import defaultdict, deque
from datetime import datetime


FAILURE_THRESHOLD = 3
TIME_WINDOW = 60
ALERT_COOLDOWN = 60
SUCCESS_WINDOW = 120


FAILURE_PATTERN = re.compile(
    r"^\s*(?P<username>\S+)\s*:\s*"
    r"(?P<count>\d+)\s+incorrect password attempts?\b",
    re.IGNORECASE
)


SUCCESS_PATTERN = re.compile(
    r"^pam_unix\(sudo:session\):\s+"
    r"session opened for user root\(uid=0\)\s+"
    r"by (?P<username>[^\s(]+)\(uid=\d+\)",
    re.IGNORECASE
)


class PrivilegeDetector:

    def __init__(self):

        self.failed_attempts = defaultdict(deque)
        self.last_alert = {}
        self.pending_failures = {}

        self.seen_cursors = set()
        self.cursor_history = deque()

    def detect(self, events):

        alerts = []

        for event in events:

            message = event.get("message", "")
            timestamp = event.get("time")
            hostname = event.get("hostname")
            boot_id = event.get("boot_id")
            cursor = event.get("cursor")

            if not timestamp or not cursor:
                continue

            if not hostname or not boot_id:
                continue

            if cursor in self.seen_cursors:
                continue

            try:

                event_time = datetime.fromisoformat(
                    timestamp
                ).timestamp()

            except (
                ValueError,
                TypeError,
                OverflowError
            ):
                continue

            # Remember processed journal events

            self.seen_cursors.add(cursor)
            self.cursor_history.append(cursor)

            if len(self.cursor_history) > 10000:

                oldest = self.cursor_history.popleft()
                self.seen_cursors.discard(oldest)

            # Remove expired correlations

            for key, record in list(
                self.pending_failures.items()
            ):

                if (
                    event_time - record["time"]
                    > SUCCESS_WINDOW
                ):

                    del self.pending_failures[key]

            failure_match = FAILURE_PATTERN.search(
                message
            )

            success_match = SUCCESS_PATTERN.search(
                message
            )

            # Phase 7A: Failed sudo authentication

            if failure_match:

                username = failure_match.group(
                    "username"
                )

                failure_count = int(
                    failure_match.group("count")
                )

                if failure_count <= 0:
                    continue

                key = (
                    hostname,
                    boot_id,
                    username
                )

                attempts = self.failed_attempts[key]

                while attempts and (
                    event_time - attempts[0][0]
                    > TIME_WINDOW
                ):
                    attempts.popleft()

                attempts.append(
                    (event_time, failure_count)
                )

                total_failures = sum(
                    count for _, count in attempts
                )

                if total_failures < FAILURE_THRESHOLD:
                    continue

                # Store correlation information

                if key not in self.pending_failures:

                    self.pending_failures[key] = {
                        "time": event_time,
                        "count": total_failures
                    }

                else:

                    self.pending_failures[key]["count"] = max(
                        self.pending_failures[key]["count"],
                        total_failures
                    )

                previous_alert = self.last_alert.get(key)

                if previous_alert is not None:

                    if (
                        event_time - previous_alert
                        < ALERT_COOLDOWN
                    ):
                        continue

                alerts.append({
                    "event": (
                        "Repeated Sudo Authentication Failures"
                    ),
                    "source": f"{username} | {hostname}",
                    "username": username,
                    "hostname": hostname,
                    "count": total_failures,
                    "severity": "MEDIUM",
                    "time": timestamp,
                    "details": (
                        f"{total_failures} reported failures "
                        f"within {TIME_WINDOW} seconds"
                    )
                })

                self.last_alert[key] = event_time

                continue

            # Phase 7B: Successful sudo after failures

            if success_match:

                username = success_match.group(
                    "username"
                )

                key = (
                    hostname,
                    boot_id,
                    username
                )

                record = self.pending_failures.get(key)

                if record is not None:

                    elapsed = event_time - record["time"]

                    if 0 <= elapsed <= SUCCESS_WINDOW:

                        alerts.append({
                            "event": (
                                "Successful Sudo After "
                                "Repeated Failures"
                            ),
                            "source": (
                                f"{username} | {hostname}"
                            ),
                            "username": username,
                            "hostname": hostname,
                            "count": record["count"],
                            "severity": "HIGH",
                            "time": timestamp,
                            "details": (
                                f"Root session opened "
                                f"{elapsed:.0f} seconds "
                                f"after repeated failures"
                            )
                        })

                # Reset after successful authentication

                self.pending_failures.pop(key, None)
                self.failed_attempts.pop(key, None)
                self.last_alert.pop(key, None)

        return alerts


def main():

    from .privilege_collector import collect_privilege_events

    print("[+] ThreadWatch Privilege Detection Engine")
    print("[+] Failure threshold:", FAILURE_THRESHOLD)
    print("[+] Time window:", TIME_WINDOW, "seconds")
    print("[+] Alert cooldown:", ALERT_COOLDOWN, "seconds")
    print("[+] Success window:", SUCCESS_WINDOW, "seconds")
    print()

    detector = PrivilegeDetector()

    events = collect_privilege_events(limit=100)

    alerts = detector.detect(events)

    print("[+] Events analyzed:", len(events))

    if not alerts:

        print("[OK] No suspicious sudo activity detected.")
        return

    for alert in alerts:

        print(
            f"[{alert['severity']}] "
            f"{alert['event']}"
        )

        print("User:", alert["username"])
        print("Hostname:", alert["hostname"])
        print("Count:", alert["count"])
        print("Details:", alert["details"])
        print("Time:", alert["time"])
        print("-" * 60)

    print("[+] Total alerts:", len(alerts))


if __name__ == "__main__":
    main()

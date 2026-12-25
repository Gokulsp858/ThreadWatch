import json
import re

from pathlib import Path
from datetime import datetime
from zoneinfo import ZoneInfo


BASE_DIR = Path(__file__).resolve().parent.parent

CONFIG_FILE = BASE_DIR / "config" / "privilege_rules.json"


ROOT_SESSION_PATTERN = re.compile(
    r"^pam_unix\((?P<service>[\w-]+):session\):\s+"
    r"session opened for user root(?:\(uid=0\))?"
    r"\s+by\s+(?P<username>[^\s(]*)"
    r"(?:\(uid=(?P<uid>\d+)\))?\s*$"
)


def load_rules():

    with CONFIG_FILE.open(
        "r",
        encoding="utf-8"
    ) as file:

        return json.load(file)


class RootSessionDetector:

    def __init__(self):

        self.rules = load_rules()

        self.timezone = ZoneInfo(
            self.rules["timezone"]
        )

    def detect(self, events):

        alerts = []

        for event in events:

            message = event.get("message", "")
            timestamp = event.get("time")
            hostname = event.get("hostname") or "Unknown"

            if not timestamp:
                continue

            match = ROOT_SESSION_PATTERN.match(message)

            if not match:
                continue

            service = match.group("service").lower()

            username = (
                match.group("username") or "Unknown"
            )

            uid = match.group("uid")

            if service in self.rules["ignored_services"]:
                continue

            if service not in self.rules["monitored_services"]:
                continue

            try:

                event_time = datetime.fromisoformat(
                    timestamp
                )

                if event_time.tzinfo is None:
                    continue

                local_time = event_time.astimezone(
                    self.timezone
                )

            except (ValueError, TypeError):
                continue

            start_hour = self.rules["working_hours"]["start"]
            end_hour = self.rules["working_hours"]["end"]

            approved = (
                username in self.rules["approved_admins"]
            )

            after_hours = not (
                start_hour <= local_time.hour < end_hour
            )

            alert_name = None
            severity = None

            # Rule 1: Direct root login

            if (
                service in ("sshd", "login")
                and self.rules["detect_direct_root_login"]
            ):

                alert_name = "Direct Root Login"
                severity = "HIGH"

            # Rule 2: Unexpected switch to root

            elif (
                service in ("su", "su-l")
                and uid != "0"
                and not approved
                and self.rules["detect_root_switch"]
            ):

                alert_name = "Unexpected Switch to Root"
                severity = "HIGH"

            # Rule 3: Unexpected administrative user

            elif (
                service == "sudo"
                and not approved
                and uid != "0"
                and self.rules["detect_unexpected_admin"]
            ):

                alert_name = "Unexpected Root Session"
                severity = "HIGH"

            # Rule 4: After-hours root session

            elif (
                service in ("sudo", "su", "su-l")
                and approved
                and after_hours
                and self.rules["detect_after_hours"]
            ):

                alert_name = "After Hours Root Session"
                severity = "MEDIUM"

            if alert_name:

                alerts.append({
                    "event": alert_name,
                    "source": (
                        f"{username} | {hostname} | {service}"
                    ),
                    "username": username,
                    "hostname": hostname,
                    "service": service,
                    "count": 1,
                    "severity": severity,
                    "time": timestamp,
                    "details": (
                        f"Root session via {service} "
                        f"at {local_time.strftime('%H:%M:%S')} IST"
                    )
                })

        return alerts


def main():

    detector = RootSessionDetector()

    print("[+] ThreadWatch Root Session Detector")
    print("[+] Configuration loaded successfully")
    print()

    print(
        "Approved admins:",
        detector.rules["approved_admins"]
    )

    print(
        "Timezone:",
        detector.rules["timezone"]
    )

    print(
        "Working hours:",
        detector.rules["working_hours"]
    )

    print(
        "Ignored services:",
        detector.rules["ignored_services"]
    )

    print(
        "Monitored services:",
        detector.rules["monitored_services"]
    )

    print("\n[+] Root session detector initialized")


if __name__ == "__main__":
    main()

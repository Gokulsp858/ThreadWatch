import json
import subprocess

from datetime import datetime, timezone

from .root_session_detector import load_rules


def collect_root_sessions(limit=30, after_cursor=None):

    events = []

    rules = load_rules()

    services = rules["monitored_services"]

    command = [
        "journalctl",
        "--no-pager",
        "--output=json"
    ]

    if not services:
        raise ValueError("No monitored services configured")

    for service in services:

        command.extend([
            "-t", service
        ])

    if after_cursor:

        command.extend([
            "--after-cursor",
            after_cursor
        ])

    else:

        command.extend([
            "-n", str(limit)
        ])

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True,
        timeout=15
    )

    for line in result.stdout.splitlines():

        try:

            entry = json.loads(line)

            message = entry.get("MESSAGE", "")
            timestamp = entry.get("__REALTIME_TIMESTAMP")
            hostname = entry.get("_HOSTNAME")
            cursor = entry.get("__CURSOR")
            pid = entry.get("_PID")
            boot_id = entry.get("_BOOT_ID")

            service = entry.get(
                "SYSLOG_IDENTIFIER",
                "Unknown"
            )

            if not timestamp or not cursor:
                continue

            if not isinstance(message, str):
                continue

            event_time = datetime.fromtimestamp(
                int(timestamp) / 1_000_000,
                tz=timezone.utc
            ).astimezone().isoformat(
                timespec="seconds"
            )

            event = {
                "time": event_time,
                "hostname": hostname,
                "pid": pid,
                "boot_id": boot_id,
                "cursor": cursor,
                "service": service,
                "message": message
            }

            events.append(event)

        except (
            json.JSONDecodeError,
            ValueError,
            TypeError,
            OverflowError
        ):
            continue

    return events


def main():

    print("[+] ThreadWatch Root Session Collector")
    print("[+] Log source: systemd journal")

    rules = load_rules()

    print(
        "[+] Monitored services:",
        rules["monitored_services"]
    )

    print()

    try:

        events = collect_root_sessions(limit=100)

        root_sessions = 0

        for event in events:

            message = event["message"]

            if "session opened for user root" not in message:
                continue

            root_sessions += 1

            print("Time:", event["time"])
            print("Hostname:", event["hostname"])
            print("Service:", event["service"])
            print("PID:", event["pid"])
            print("Message:", message)
            print("-" * 60)

        print(
            "[+] Total journal events:",
            len(events)
        )

        print(
            "[+] Root sessions identified:",
            root_sessions
        )

    except subprocess.CalledProcessError as error:

        print(
            "[ERROR] Journal collection failed:",
            error.stderr
        )

    except subprocess.TimeoutExpired:

        print("[ERROR] Journal collection timed out")

    except FileNotFoundError:

        print("[ERROR] journalctl is unavailable")


if __name__ == "__main__":
    main()


import json
import subprocess

from datetime import datetime, timezone


def collect_privilege_events(limit=30, after_cursor=None):

    events = []

    command = [
        "journalctl",
        "-t", "sudo",
        "--no-pager",
        "--output=json"
    ]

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
            cursor = entry.get("__CURSOR")
            pid = entry.get("_PID")
            hostname = entry.get("_HOSTNAME")
            boot_id = entry.get("_BOOT_ID")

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

    print("[+] ThreadWatch Privilege Event Collector")
    print("[+] Log source: systemd journal")
    print("[+] Collecting sudo events\n")

    try:

        events = collect_privilege_events(limit=15)

        if not events:

            print("[INFO] No sudo events found.")
            return

        for event in events:

            print("Time:", event["time"])
            print("Hostname:", event["hostname"])
            print("PID:", event["pid"])

            message = event["message"]

            # Hide command arguments in console output
            if "COMMAND=" in message:

                message = (
                    message.split("COMMAND=", 1)[0]
                    + "COMMAND=[REDACTED]"
                )

            print("Message:", message)
            print("-" * 60)

        print(
            "[+] Total events collected:",
            len(events)
        )

    except subprocess.CalledProcessError as error:

        print(
            "[ERROR] Journal collection failed:",
            error.stderr
        )

    except subprocess.TimeoutExpired:

        print("[ERROR] Journal collection timed out.")

    except FileNotFoundError:

        print("[ERROR] journalctl is unavailable.")


if __name__ == "__main__":
    main()

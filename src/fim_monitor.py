
from time import sleep

from .fim_detector import detect_changes
from .database import init_db, save_alerts

SCAN_INTERVAL = 5


def start_monitor():

    init_db()

    from .state_manager import StateManager

    state = StateManager("fim")

    try:
        active_alerts = state.load()

        for event, filename in active_alerts:
            pass

        print("[+] Restored FIM alerts:", len(active_alerts))

    except (ValueError, OSError) as error:
        print("[WARNING] Resetting FIM state", error)
        active_alerts = set()

    print("[+] Mini SOC File Integrity Monitor Started")
    print("[+] Scan interval:", SCAN_INTERVAL, "seconds")
    print("[+] SQLite integration enabled")
    print("[+] Duplicate alert prevention enabled")
    print("[+] Press Ctrl+C to stop\n")

    try:

        while True:

            try:

                alerts = detect_changes()
                current_alerts = set()
                new_alerts = []

                for alert in alerts:

                    alert_key = (
                        alert["event"],
                        alert["file"]
                    )

                    current_alerts.add(alert_key)

                    if alert_key not in active_alerts:

                        db_alert = {
                            "event": (
                                "FIM: " + alert["event"]
                                + " - " + alert["file"]
                            ),
                            "source": "Local Filesystem",
                            "severity": alert["severity"],
                            "count": 1,
                            "time": alert["time"]
                        }

                        new_alerts.append(db_alert)

                if new_alerts:

                    save_alerts(new_alerts)

                    for alert in new_alerts:

                        print(
                            f"[{alert['severity']}] "
                            f"{alert['event']} | "
                            f"Time: {alert['time']}",
                            flush=True
                        )

                    print(
                        "[DB] Saved alerts:",
                        len(new_alerts),
                        flush=True
                    )

                cleared_alerts = (
                    active_alerts - current_alerts
                )

                for event, filename in sorted(cleared_alerts):

                    print(
                        f"[CLEARED] {event} | "
                        f"File: {filename}",
                        flush=True
                    )

                if current_alerts != active_alerts or not state.path.exists():
                    state.save(current_alerts)

                active_alerts = current_alerts

            except Exception as error:

                print("[ERROR] FIM monitoring failed:", error)

            sleep(SCAN_INTERVAL)

    except KeyboardInterrupt:

        print("\n[+] File integrity monitor stopped")


if __name__ == "__main__":
    start_monitor()

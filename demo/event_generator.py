from datetime import datetime, timezone
import random
import time


EVENTS = [
    {
        "event": "Repeated failed SSH login attempts",
        "source": "192.0.2.15",
        "severity": "HIGH",
        "count": 8
    },
    {
        "event": "Successful login after repeated failures",
        "source": "192.0.2.15",
        "severity": "HIGH",
        "count": 9
    },
    {
        "event": "Repeated Sudo Authentication Failures",
        "source": "demo_user | workstation-01",
        "severity": "MEDIUM",
        "count": 3
    },
    {
        "event": "Successful Sudo After Repeated Failures",
        "source": "demo_user | workstation-01",
        "severity": "HIGH",
        "count": 3
    },
    {
        "event": "Suspicious Executable Location",
        "source": "demo_process | /tmp/demo_process",
        "severity": "MEDIUM",
        "count": 1
    },
    {
        "event": "Sustained High CPU Usage",
        "source": "python | PID 2451",
        "severity": "MEDIUM",
        "count": 3
    },
    {
        "event": "Sustained High Memory Usage",
        "source": "demo_service | PID 3452",
        "severity": "MEDIUM",
        "count": 3
    },
    {
        "event": "New User Account Created",
        "source": "lab_user | UID: 1500",
        "severity": "MEDIUM",
        "count": 1
    },
    {
        "event": "Account Changed to UID 0",
        "source": "lab_user | UID: 1500 -> 0",
        "severity": "HIGH",
        "count": 1
    },
    {
        "event": "User Added to Privileged Group",
        "source": "lab_user | sudo",
        "severity": "HIGH",
        "count": 1
    },
    {
        "event": "Possible TCP Port Scan against 192.0.2.50",
        "source": "198.51.100.25",
        "severity": "HIGH",
        "count": 32
    },
    {
        "event": "FIM: File Modified - config.txt",
        "source": "Local Filesystem",
        "severity": "HIGH",
        "count": 1
    },
    {
        "event": "New Loopback Listening Port",
        "source": "TCP | 127.0.0.1 | Port 8080",
        "severity": "MEDIUM",
        "count": 1
    },
    {
        "event": "Connection to Blocklisted IP",
        "source": "demo_process | 203.0.113.10",
        "severity": "HIGH",
        "count": 1
    },
    {
        "event": "Zombie Process Detected",
        "source": "demo_worker | PID 7854",
        "severity": "LOW",
        "count": 1
    },
    {
        "event": "Successful SSH login",
        "source": "192.0.2.100",
        "severity": "INFO",
        "count": 1
    },
    {
        "event": "Unexpected Root Session",
        "source": "demo_admin | workstation-02",
        "severity": "HIGH",
        "count": 1
    },
    {
        "event": "Sudoers Permissions Modified",
        "source": "/etc/sudoers.d/demo_rule",
        "severity": "HIGH",
        "count": 1
    }
]


def generate_alert(timestamp=None, rng=None):

    rng = rng if rng is not None else random

    event = rng.choice(EVENTS).copy()

    if timestamp is None:
        timestamp = time.time()

    event_time = datetime.fromtimestamp(
        timestamp,
        timezone.utc
    ).isoformat(timespec="seconds")

    event["time"] = event_time

    return event


def generate_initial_alerts():

    alerts = []
    now = time.time()

    for index, event in enumerate(EVENTS):

        alert = event.copy()

        timestamp = now - (
            (len(EVENTS) - index) * 30
        )

        alert["time"] = datetime.fromtimestamp(
            timestamp,
            timezone.utc
        ).isoformat(timespec="seconds")

        alerts.append(alert)

    return alerts


def main():

    print("[+] ThreadWatch Demo Event Generator")
    print("[+] Mode: SIMULATION")
    print("[+] No real system data collected")
    print("[+] Available scenarios:", len(EVENTS))
    print()

    alerts = generate_initial_alerts()

    for alert in alerts[:5]:

        print(
            f"[{alert['severity']}] "
            f"{alert['event']}"
        )

        print("Source:", alert["source"])
        print("Count:", alert["count"])
        print("Time:", alert["time"])
        print("-" * 55)

    print("[+] Initial alerts:", len(alerts))

    print("\n[+] Random simulated alert")

    alert = generate_alert()

    print(
        f"[{alert['severity']}] "
        f"{alert['event']}"
    )

    print("\n[PASS] Demo event generation completed")


if __name__ == "__main__":
    main()

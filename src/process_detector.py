from datetime import datetime
from .process_collector import collect_processes


SUSPICIOUS_PATHS = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/"
)


def detect_suspicious_processes():

    processes = collect_processes()
    alerts = []

    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    for process in processes:

        pid = process["pid"]
        name = process.get("name") or "Unknown"
        exe = process.get("exe") or ""
        status = process.get("status")
        username = process.get("username") or "Unknown"
        created = process.get("create_time")
        ppid = process.get("ppid")

        # Rule 1: Suspicious executable location

        if exe.startswith(SUSPICIOUS_PATHS):

            severity = (
                "HIGH" if username == "root"
                else "MEDIUM"
            )

            alerts.append({
                "event": "Suspicious Executable Location",
                "pid": pid,
                "ppid": ppid,
                "process": name,
                "username": username,
                "create_time": created,
                "details": exe,
                "severity": severity,
                "time": timestamp
            })

        # Rule 2: Zombie process detection

        if status == "zombie":

            alerts.append({
                "event": "Zombie Process Detected",
                "pid": pid,
                "ppid": ppid,
                "process": name,
                "username": username,
                "create_time": created,
                "details": "Process has zombie status",
                "severity": "LOW",
                "time": timestamp
            })

    return alerts


def main():

    print("[+] ThreadWatch Process Detection Engine")
    print("[+] Analyzing running processes\n")

    alerts = detect_suspicious_processes()

    if not alerts:

        print("[OK] No suspicious process indicators detected.")
        return

    for alert in alerts:

        print(
            f"[{alert['severity']}] "
            f"{alert['event']}"
        )

        print("PID:", alert["pid"])
        print("PPID:", alert["ppid"])
        print("Process:", alert["process"])
        print("User:", alert["username"])
        print("Details:", alert["details"])
        print("Time:", alert["time"])
        print("-" * 50)

    print("[+] Total alerts:", len(alerts))


if __name__ == "__main__":
    main()

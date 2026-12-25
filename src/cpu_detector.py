from datetime import datetime
from time import sleep
from .process_collector import collect_processes

CPU_THRESHOLD = 80.0
REQUIRED_READINGS = 3
SCAN_INTERVAL = 5


class CPUDetector:

    def __init__(self):

        self.high_cpu_counts = {}

    def detect(self, processes):

        alerts = []
        current_high_cpu = {}

        for process in processes:

            pid = process["pid"]
            name = process["name"]
            cpu = process.get("cpu_percent")
            created = process.get("create_time")

            if cpu is None or created is None:
                continue

            process_key = (pid, created)

            if cpu >= CPU_THRESHOLD:

                count = self.high_cpu_counts.get(
                    process_key, 0
                ) + 1

                current_high_cpu[process_key] = count

                if count == REQUIRED_READINGS:

                    alerts.append({
                        "event": "Sustained High CPU Usage",
                        "pid": pid,
                        "process": name,
                        "details": f"CPU usage: {cpu:.2f}%",
                        "count": count,
                        "severity": "MEDIUM",
                        "time": datetime.now().astimezone().isoformat(
                            timespec="seconds"
                        )
                    })

        self.high_cpu_counts = current_high_cpu

        return alerts


def main():

    detector = CPUDetector()

    print("[+] Mini SOC CPU Detection Engine")
    print("[+] CPU threshold:", CPU_THRESHOLD, "%")
    print("[+] Required readings:", REQUIRED_READINGS)
    print("[+] Press Ctrl+C to stop\n")

    try:

        while True:

            processes = collect_processes()
            alerts = detector.detect(processes)

            for alert in alerts:

                print(f"[{alert['severity']}] {alert['event']}")
                print("PID:", alert["pid"])
                print("Process:", alert["process"])
                print("Details:", alert["details"])
                print("Consecutive readings:", alert["count"])
                print("Time:", alert["time"])
                print("-" * 50)

            sleep(SCAN_INTERVAL)

    except KeyboardInterrupt:

        print("\n[+] CPU detector stopped")


if __name__ == "__main__":
    main()

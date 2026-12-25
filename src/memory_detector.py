from datetime import datetime
from time import sleep
from .process_collector import collect_processes

MEMORY_THRESHOLD = 20.0
REQUIRED_READINGS = 3
SCAN_INTERVAL = 5


class MemoryDetector:

    def __init__(self):

        self.high_memory_counts = {}

    def detect(self, processes):

        alerts = []
        current_high_memory = {}

        for process in processes:

            pid = process["pid"]
            name = process["name"]
            memory = process.get("memory_percent")
            created = process.get("create_time")

            if memory is None or created is None:
                continue

            process_key = (pid, created)

            if memory >= MEMORY_THRESHOLD:

                count = self.high_memory_counts.get(
                    process_key, 0
                ) + 1

                current_high_memory[process_key] = count

                if count == REQUIRED_READINGS:

                    alerts.append({
                        "event": "Sustained High Memory Usage",
                        "pid": pid,
                        "process": name,
                        "details": (
                            f"Memory usage: {memory:.2f}%"
                        ),
                        "count": count,
                        "severity": "MEDIUM",
                        "time": datetime.now().astimezone().isoformat(
                            timespec="seconds"
                        )
                    })

        self.high_memory_counts = current_high_memory

        return alerts


def main():

    detector = MemoryDetector()

    print("[+] ThreadWatch Memory Detection Engine")
    print("[+] Memory threshold:", MEMORY_THRESHOLD, "%")
    print("[+] Required readings:", REQUIRED_READINGS)
    print("[+] Scan interval:", SCAN_INTERVAL, "seconds")
    print("[+] Press Ctrl+C to stop\n")

    try:

        while True:

            processes = collect_processes()

            alerts = detector.detect(processes)

            for alert in alerts:

                print(
                    f"[{alert['severity']}] "
                    f"{alert['event']}"
                )

                print("PID:", alert["pid"])
                print("Process:", alert["process"])
                print("Details:", alert["details"])
                print("Consecutive readings:", alert["count"])
                print("Time:", alert["time"])
                print("-" * 50)

            sleep(SCAN_INTERVAL)

    except KeyboardInterrupt:

        print("\n[+] Memory detector stopped")


if __name__ == "__main__":
    main()


import psutil
from time import sleep

SAMPLE_INTERVAL = 1


def collect_processes():

    processes = []
    sampled_processes = []

    # Initialize CPU measurements
    for process in psutil.process_iter():

        try:

            process.cpu_percent(interval=None)
            sampled_processes.append(process)

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            continue

    # Wait for CPU measurement
    sleep(SAMPLE_INTERVAL)

    # Collect process information
    for process in sampled_processes:

        try:

            info = process.as_dict(attrs=[
                "pid",
                "ppid",
                "name",
                "username",
                "exe",
                "status",
                "memory_percent",
                "create_time"
            ])

            info["cpu_percent"] = process.cpu_percent(
                interval=None
            )

            processes.append(info)

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            continue

    return processes


def main():

    print("[+] Mini SOC Process Information Collector")
    print("[+] CPU sampling interval:", SAMPLE_INTERVAL)
    print("[+] Collecting process information\n")

    processes = collect_processes()

    processes.sort(
        key=lambda p: p["cpu_percent"],
        reverse=True
    )

    for process in processes[:10]:

        print("PID:", process["pid"])
        print("PPID:", process["ppid"])
        print("Name:", process["name"])
        print("User:", process["username"])
        print("Executable:", process["exe"])
        print("Status:", process["status"])
        print("CPU:", process["cpu_percent"], "%")
        print(
            "Memory:",
            round(process["memory_percent"] or 0, 2),
            "%"
        )

        print("-" * 50)

    print("[+] Total processes collected:", len(processes))


if __name__ == "__main__":
    main()

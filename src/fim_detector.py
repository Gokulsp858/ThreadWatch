
import json
from datetime import datetime

from .fim_baseline import (
    MONITOR_DIR,
    BASELINE_FILE,
    calculate_hash
)


def load_baseline():

    with open(BASELINE_FILE, "r") as file:
        baseline = json.load(file)

    return baseline["files"]


def scan_current_files():

    if not MONITOR_DIR.is_dir():
        raise FileNotFoundError(
            "Monitoring directory is unavailable"
        )

    current_files = {}

    for file_path in sorted(MONITOR_DIR.rglob("*")):

        if file_path.is_symlink():
            continue

        if file_path.is_file():

            relative_path = str(
                file_path.relative_to(MONITOR_DIR)
            )

            current_files[relative_path] = (
                calculate_hash(file_path)
            )

    return current_files


def detect_changes():

    baseline = load_baseline()
    current_files = scan_current_files()

    alerts = []

    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    # Detect modified and deleted files

    for filename, old_hash in baseline.items():

        if filename not in current_files:

            alerts.append({
                "event": "File Deleted",
                "file": filename,
                "severity": "HIGH",
                "time": timestamp
            })

        elif current_files[filename] != old_hash:

            alerts.append({
                "event": "File Modified",
                "file": filename,
                "severity": "HIGH",
                "time": timestamp
            })

    # Detect newly created files

    for filename in current_files:

        if filename not in baseline:

            alerts.append({
                "event": "File Created",
                "file": filename,
                "severity": "MEDIUM",
                "time": timestamp
            })

    return alerts


def main():

    print("[+] Mini SOC File Integrity Detector")
    print("[+] Monitoring directory:", MONITOR_DIR)
    print("[+] Comparing files with trusted baseline\n")

    try:
        alerts = detect_changes()

    except (OSError, ValueError, KeyError) as error:

        print("[ERROR] Integrity scan failed:", error)
        return

    if not alerts:

        print("[OK] No file integrity violations detected.")
        return

    for alert in alerts:

        print(
            f"[{alert['severity']}] "
            f"{alert['event']} | "
            f"File: {alert['file']} | "
            f"Time: {alert['time']}"
        )

    print("\n[+] Total violations:", len(alerts))


if __name__ == "__main__":
    main()


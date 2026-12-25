from datetime import datetime

from .sudoers_collector import collect_sudoers
from .sudoers_baseline import load_baseline


def detect_sudoers_changes(baseline, current):

    alerts = []

    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    def add_alert(event, path, severity, details):

        alerts.append({
            "event": event,
            "source": path,
            "severity": severity,
            "details": details,
            "count": 1,
            "time": timestamp
        })

    baseline_paths = set(baseline)
    current_paths = set(current)

    # Detect a uniform filesystem device change
    if baseline_paths == current_paths and len(baseline_paths) >= 2:
        first = min(baseline_paths)
        before = baseline[first]["device"]
        after = current[first]["device"]

        if before != after and all(
            baseline[p]["device"] == before
            and current[p] == dict(baseline[p], device=after)
            for p in baseline_paths
        ):
            add_alert(
                "Sudoers Filesystem Device Changed",
                first,
                "MEDIUM",
                f"Device {before} -> {after} across {len(baseline)} paths. Verify mount."
            )
            return alerts

    # Rule 1: New configuration entry

    created_paths = current_paths - baseline_paths

    for path in sorted(created_paths):

        info = current[path]

        add_alert(
            "Sudoers Configuration Created",
            path,
            "HIGH",
            (
                f"Type: {info['type']} | "
                f"Permissions: {info['permissions']}"
            )
        )

        if info["type"] != "REGULAR":

            add_alert(
                "Unexpected Sudoers File Type",
                path,
                "HIGH",
                f"File type: {info['type']}"
            )

    # Rule 2: Deleted configuration

    deleted_paths = baseline_paths - current_paths

    for path in sorted(deleted_paths):

        add_alert(
            "Sudoers Configuration Deleted",
            path,
            "HIGH",
            "Previously monitored path is missing"
        )

    # Compare existing paths

    existing_paths = baseline_paths & current_paths

    for path in sorted(existing_paths):

        old = baseline[path]
        new = current[path]

        initial_count = len(alerts)

        # Rule 3: File type modification

        if old["type"] != new["type"]:

            add_alert(
                "Sudoers File Type Modified",
                path,
                "HIGH",
                f"Type: {old['type']} -> {new['type']}"
            )

        # Rule 4: Permission modification

        if old["permissions"] != new["permissions"]:

            add_alert(
                "Sudoers Permissions Modified",
                path,
                "HIGH",
                (
                    f"Permissions: {old['permissions']} "
                    f"-> {new['permissions']}"
                )
            )

        # Rule 5: Ownership modification

        if old["uid"] != new["uid"]:

            add_alert(
                "Sudoers Owner Modified",
                path,
                "HIGH",
                f"UID: {old['uid']} -> {new['uid']}"
            )

        # Rule 6: Group ownership modification

        if old["gid"] != new["gid"]:

            add_alert(
                "Sudoers Group Modified",
                path,
                "HIGH",
                f"GID: {old['gid']} -> {new['gid']}"
            )

        # Rule 7: Compare inode and device
        if old["inode"] != new["inode"]:
            add_alert(
                "Sudoers File Replaced",
                path,
                "HIGH",
                f"Inode {old['inode']} -> {new['inode']} | "
                f"Device {old['device']} -> {new['device']}"
            )

        elif old["device"] != new["device"]:
            add_alert(
                "Sudoers Path Device Changed",
                path,
                "HIGH",
                f"Device {old['device']} -> {new['device']}"
            )

        # Rule 8: Possible content modification

        if (
            old["type"] == "REGULAR"
            and new["type"] == "REGULAR"
        ):

            if (
                old["size"] != new["size"]
                or old["mtime_ns"] != new["mtime_ns"]
            ):

                add_alert(
                    "Sudoers File Modification Detected",
                    path,
                    "HIGH",
                    (
                        f"Size: {old['size']} "
                        f"-> {new['size']} bytes | "
                        f"Modified: {new['modified']}"
                    )
                )

        # Rule 9: Other metadata modification

        if (
            old["ctime_ns"] != new["ctime_ns"]
            and len(alerts) == initial_count
            and new["type"] == "REGULAR"
        ):

            add_alert(
                "Sudoers Metadata Changed",
                path,
                "MEDIUM",
                "File status change timestamp modified"
            )

    return alerts


def main():

    print("[+] ThreadWatch Sudoers Integrity Detector")
    print("[+] Monitoring mode: Metadata")
    print("[+] Loading sudoers baseline")

    try:

        baseline = load_baseline()["files"]

        current = collect_sudoers()

        print(
            "[+] Baseline paths:",
            len(baseline)
        )

        print(
            "[+] Current paths:",
            len(current)
        )

        print("[+] Comparing file metadata\n")

        alerts = detect_sudoers_changes(
            baseline,
            current
        )

        if not alerts:

            print(
                "[OK] No sudoers metadata changes detected."
            )

            return

        for alert in alerts:

            print(
                f"[{alert['severity']}] "
                f"{alert['event']}"
            )

            print("Path:", alert["source"])
            print("Details:", alert["details"])
            print("Time:", alert["time"])
            print("-" * 60)

        print(
            "[+] Total alerts:",
            len(alerts)
        )

    except (OSError, ValueError, KeyError) as error:

        print(
            "[ERROR] Sudoers detection failed:",
            error
        )


if __name__ == "__main__":
    main()

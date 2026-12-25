from datetime import datetime

from .group_collector import (
    collect_groups,
    PRIVILEGED_GROUPS
)

from .group_baseline import load_baseline


def detect_group_changes(baseline, current):

    alerts = []

    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    def add_alert(event, source, severity, details):

        alerts.append({
            "event": event,
            "source": source,
            "severity": severity,
            "details": details,
            "count": 1,
            "time": timestamp
        })

    for group_name, severity in PRIVILEGED_GROUPS.items():

        old_group = baseline.get(group_name)
        new_group = current.get(group_name)

        # Rule 1: Sensitive group created

        if old_group is None and new_group is not None:

            add_alert(
                "Sensitive Group Created",
                group_name,
                "MEDIUM",
                f"GID: {new_group['gid']}"
            )

            for username in new_group["members"]:

                add_alert(
                    "User Added to Privileged Group",
                    f"{username} | {group_name}",
                    severity,
                    f"User {username} added to {group_name}"
                )

            continue

        # Rule 2: Sensitive group deleted

        if old_group is not None and new_group is None:

            add_alert(
                "Sensitive Group Deleted",
                group_name,
                "HIGH",
                f"Previous GID: {old_group['gid']}"
            )

            continue

        # Skip groups absent from both snapshots

        if old_group is None and new_group is None:
            continue

        # Rule 3: Group ID modified

        if old_group["gid"] != new_group["gid"]:

            add_alert(
                "Privileged Group GID Modified",
                group_name,
                "HIGH",
                (
                    f"GID: {old_group['gid']} "
                    f"-> {new_group['gid']}"
                )
            )

        old_members = set(old_group["members"])
        new_members = set(new_group["members"])

        # Rule 4: New privileged group membership

        added_members = new_members - old_members

        for username in sorted(added_members):

            add_alert(
                "User Added to Privileged Group",
                f"{username} | {group_name}",
                severity,
                f"User {username} added to {group_name}"
            )

        # Rule 5: Privileged group membership removed

        removed_members = old_members - new_members

        for username in sorted(removed_members):

            add_alert(
                "User Removed from Privileged Group",
                f"{username} | {group_name}",
                "MEDIUM",
                f"User {username} removed from {group_name}"
            )

        # Rule 6: Primary membership changed
        # while effective membership remains unchanged

        old_primary = set(old_group["primary_members"])
        new_primary = set(new_group["primary_members"])

        changed_primary = (
            old_primary ^ new_primary
        ) & old_members & new_members

        for username in sorted(changed_primary):

            if username in new_primary:

                details = (
                    f"{group_name} became primary group"
                )

            else:

                details = (
                    f"{group_name} became supplementary group"
                )

            add_alert(
                "Privileged Membership Type Changed",
                f"{username} | {group_name}",
                "MEDIUM",
                details
            )

    return alerts


def main():

    print("[+] ThreadWatch Privileged Group Detector")
    print("[+] Loading group baseline")

    try:

        baseline = load_baseline()["groups"]

        current = collect_groups()

        print(
            "[+] Baseline groups:",
            len(baseline)
        )

        print(
            "[+] Current groups:",
            len(current)
        )

        print(
            "[+] Sensitive groups monitored:",
            len(PRIVILEGED_GROUPS)
        )

        print("[+] Comparing group memberships\n")

        alerts = detect_group_changes(
            baseline,
            current
        )

        if not alerts:

            print(
                "[OK] No privileged group changes detected."
            )

            return

        for alert in alerts:

            print(
                f"[{alert['severity']}] "
                f"{alert['event']}"
            )

            print("Source:", alert["source"])
            print("Details:", alert["details"])
            print("Time:", alert["time"])
            print("-" * 60)

        print(
            "[+] Total alerts:",
            len(alerts)
        )

    except (OSError, ValueError, KeyError) as error:

        print(
            "[ERROR] Group detection failed:",
            error
        )


if __name__ == "__main__":
    main()

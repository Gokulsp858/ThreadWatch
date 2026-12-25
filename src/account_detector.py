from datetime import datetime

from .account_collector import collect_accounts
from .account_baseline import load_baseline


def detect_account_changes(baseline, current):

    alerts = []

    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    def add_alert(event, username, severity, details):

        alerts.append({
            "event": event,
            "source": username,
            "severity": severity,
            "details": details,
            "count": 1,
            "time": timestamp
        })

    baseline_users = set(baseline)
    current_users = set(current)

    # Rule 1: New account creation

    new_users = current_users - baseline_users

    for username in sorted(new_users):

        account = current[username]

        uid = account["uid"]
        shell = account["shell"]

        if uid == 0:

            add_alert(
                "New UID 0 Account Created",
                username,
                "HIGH",
                f"UID: {uid} | Shell: {shell}"
            )

        elif account["account_type"] == "REGULAR":

            add_alert(
                "New User Account Created",
                username,
                "MEDIUM",
                f"UID: {uid} | Shell: {shell}"
            )

        else:

            add_alert(
                "New System or Other Account",
                username,
                "INFO",
                f"UID: {uid} | Shell: {shell}"
            )

    # Rule 2: Account deletion

    deleted_users = baseline_users - current_users

    for username in sorted(deleted_users):

        old_account = baseline[username]

        severity = (
            "HIGH"
            if old_account["uid"] == 0
            else "MEDIUM"
        )

        add_alert(
            "User Account Deleted",
            username,
            severity,
            f"Previous UID: {old_account['uid']}"
        )

    # Rule 3: Existing account modifications

    existing_users = baseline_users & current_users

    for username in sorted(existing_users):

        old = baseline[username]
        new = current[username]

        # UID modification

        if old["uid"] != new["uid"]:

            if new["uid"] == 0:

                add_alert(
                    "Account Changed to UID 0",
                    username,
                    "HIGH",
                    f"UID: {old['uid']} -> {new['uid']}"
                )

            else:

                add_alert(
                    "Account UID Modified",
                    username,
                    "HIGH" if old["uid"] == 0 else "MEDIUM",
                    f"UID: {old['uid']} -> {new['uid']}"
                )

        # Primary group modification

        if old["gid"] != new["gid"]:

            add_alert(
                "Primary Group Modified",
                username,
                "MEDIUM",
                f"GID: {old['gid']} -> {new['gid']}"
            )

        # Login shell modification

        if old["shell"] != new["shell"]:

            add_alert(
                "Login Shell Modified",
                username,
                "MEDIUM",
                f"Shell: {old['shell']} -> {new['shell']}"
            )

        # Home directory modification

        if old["home"] != new["home"]:

            add_alert(
                "Home Directory Modified",
                username,
                "INFO",
                f"Home: {old['home']} -> {new['home']}"
            )

    return alerts


def main():

    print("[+] ThreadWatch Account Detection Engine")
    print("[+] Loading account baseline")

    try:

        baseline = load_baseline()["accounts"]

        current = collect_accounts()

        print("[+] Baseline accounts:", len(baseline))
        print("[+] Current accounts:", len(current))
        print("[+] Comparing account information\n")

        alerts = detect_account_changes(
            baseline,
            current
        )

        if not alerts:

            print("[OK] No account changes detected.")
            return

        for alert in alerts:

            print(
                f"[{alert['severity']}] "
                f"{alert['event']}"
            )

            print("User:", alert["source"])
            print("Details:", alert["details"])
            print("Time:", alert["time"])
            print("-" * 60)

        print("[+] Total alerts:", len(alerts))

    except (OSError, ValueError, KeyError) as error:

        print("[ERROR] Account detection failed:", error)


if __name__ == "__main__":
    main()

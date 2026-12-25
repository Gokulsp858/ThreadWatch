from datetime import datetime

from .listening_port_collector import collect_listening_ports

from .listening_port_baseline import (
    load_baseline,
    build_snapshot
)


def get_process_identity(listener):

    return {
        (
            process.get("process_name") or "Unknown",
            process.get("username") or "Unknown",
            process.get("executable") or "Unknown"
        )
        for process in listener.get("processes", [])
    }


def detect_listening_changes(baseline, current):

    alerts = []

    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    def add_alert(event, listener, severity, details):

        alerts.append({
            "event": event,
            "source": (
                f"{listener['protocol']} | "
                f"{listener['local_ip']} | "
                f"Port {listener['local_port']}"
            ),
            "local_ip": listener["local_ip"],
            "local_port": listener["local_port"],
            "protocol": listener["protocol"],
            "scope": listener["scope"],
            "severity": severity,
            "details": details,
            "count": 1,
            "time": timestamp
        })

    baseline_keys = set(baseline)
    current_keys = set(current)

    new_keys = current_keys - baseline_keys
    removed_keys = baseline_keys - current_keys
    existing_keys = baseline_keys & current_keys

    exposure_changes = set()

    # Rule 1: Newly observed listening endpoints

    for key in sorted(new_keys):

        listener = current[key]

        scope = listener["scope"]
        port = listener["local_port"]
        protocol = listener["protocol"]
        family = listener["family"]

        process_names = sorted({
            process.get("process_name") or "Unknown"
            for process in listener.get("processes", [])
        })

        process_text = ", ".join(process_names)

        # Check whether an existing loopback-only port
        # now has a non-loopback binding.

        previous_matches = [
            (old_key, old)
            for old_key, old in baseline.items()
            if old["local_port"] == port
            and old["protocol"] == protocol
            and old["family"] == family
        ]

        previously_loopback_only = (
            bool(previous_matches)
            and all(
                old["scope"] == "LOOPBACK"
                for _, old in previous_matches
            )
        )

        if (
            previously_loopback_only
            and scope in (
                "ALL_INTERFACES",
                "PRIVATE",
                "PUBLIC",
                "LINK_LOCAL"
            )
        ):

            add_alert(
                "Listening Port Exposure Increased",
                listener,
                "HIGH",
                (
                    f"Previous scope: LOOPBACK | "
                    f"Current scope: {scope} | "
                    f"Process: {process_text}"
                )
            )

            for old_key, old in previous_matches:

                if old_key in removed_keys:
                    exposure_changes.add(old_key)

            continue

        # Rule 2: All-interface listener

        if scope == "ALL_INTERFACES":

            add_alert(
                "New All-Interface Listening Port",
                listener,
                "HIGH",
                f"Process: {process_text}"
            )

        # Rule 3: Public address listener

        elif scope == "PUBLIC":

            add_alert(
                "New Public Address Listening Port",
                listener,
                "HIGH",
                f"Process: {process_text}"
            )

        # Rule 4: Loopback listener

        elif scope == "LOOPBACK":

            add_alert(
                "New Loopback Listening Port",
                listener,
                "MEDIUM",
                f"Process: {process_text}"
            )

        # Rule 5: Private network listener

        elif scope == "PRIVATE":

            add_alert(
                "New Private Network Listening Port",
                listener,
                "MEDIUM",
                f"Process: {process_text}"
            )

        else:

            add_alert(
                "New Listening Port",
                listener,
                "MEDIUM",
                (
                    f"Scope: {scope} | "
                    f"Process: {process_text}"
                )
            )

    # Rule 6: Previously observed listener disappeared

    for key in sorted(removed_keys):

        if key in exposure_changes:
            continue

        listener = baseline[key]

        add_alert(
            "Listening Port No Longer Observed",
            listener,
            "INFO",
            "Previously observed TCP listener is missing"
        )

    # Rule 7: Process identity modification

    for key in sorted(existing_keys):

        old = baseline[key]
        new = current[key]

        old_processes = get_process_identity(old)
        new_processes = get_process_identity(new)

        if old_processes != new_processes:

            add_alert(
                "Listening Process Identity Changed",
                new,
                "MEDIUM",
                (
                    f"Previous: {sorted(old_processes)} | "
                    f"Current: {sorted(new_processes)}"
                )
            )

    return alerts


def main():

    print("[+] ThreadWatch Listening Port Detector")
    print("[+] Loading listening port baseline")

    try:

        baseline = load_baseline()["listeners"]

        listeners = collect_listening_ports()

        current = build_snapshot(listeners)

        print(
            "[+] Baseline endpoints:",
            len(baseline)
        )

        print(
            "[+] Current endpoints:",
            len(current)
        )

        print("[+] Comparing listening endpoints\n")

        alerts = detect_listening_changes(
            baseline,
            current
        )

        if not alerts:

            print(
                "[OK] No listening port changes detected."
            )

            return

        for alert in alerts:

            print(
                f"[{alert['severity']}] "
                f"{alert['event']}"
            )

            print("Source:", alert["source"])
            print("Scope:", alert["scope"])
            print("Details:", alert["details"])
            print("Time:", alert["time"])

            print("-" * 60)

        print(
            "[+] Total alerts:",
            len(alerts)
        )

    except (OSError, ValueError, KeyError) as error:

        print(
            "[ERROR] Listening port detection failed:",
            error
        )


if __name__ == "__main__":
    main()

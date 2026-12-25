import json
import os
import tempfile

from pathlib import Path
from datetime import datetime

from .listening_port_collector import collect_listening_ports


BASE_DIR = Path(__file__).resolve().parent.parent

BASELINE_DIR = BASE_DIR / "baselines"

BASELINE_FILE = (
    BASELINE_DIR / "listening_ports_baseline.json"
)


def build_snapshot(listeners):

    snapshot = {}

    for listener in listeners:

        protocol = listener["protocol"]
        family = listener["family"]
        local_ip = listener["local_ip"]
        local_port = listener["local_port"]

        key = (
            f"{protocol}|{family}|"
            f"{local_ip}|{local_port}"
        )

        if key not in snapshot:

            snapshot[key] = {
                "protocol": protocol,
                "family": family,
                "local_ip": local_ip,
                "local_port": local_port,
                "scope": listener["scope"],
                "processes": []
            }

        process_info = {
            "process_name": listener.get(
                "process_name", "Unknown"
            ),
            "username": listener.get(
                "username", "Unknown"
            ),
            "executable": listener.get("executable")
        }

        if process_info not in snapshot[key]["processes"]:

            snapshot[key]["processes"].append(
                process_info
            )

    for record in snapshot.values():

        record["processes"].sort(
            key=lambda p: (
                p["process_name"] or "",
                p["username"] or "",
                p["executable"] or ""
            )
        )

    return snapshot


def create_baseline():

    BASELINE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    listeners = collect_listening_ports()

    snapshot = build_snapshot(listeners)

    baseline = {
        "version": 1,
        "created_at": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "total_listeners": len(snapshot),
        "listeners": snapshot
    }

    temp_path = None

    try:

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=BASELINE_DIR,
            delete=False
        ) as temp_file:

            temp_path = Path(temp_file.name)

            json.dump(
                baseline,
                temp_file,
                indent=4,
                sort_keys=True
            )

            temp_file.flush()
            os.fsync(temp_file.fileno())

        # Prevent accidental baseline overwrite

        os.link(temp_path, BASELINE_FILE)

    finally:

        if temp_path is not None:

            temp_path.unlink(missing_ok=True)

    return baseline


def load_baseline():

    if not BASELINE_FILE.exists():

        raise FileNotFoundError(
            "Listening port baseline does not exist"
        )

    with BASELINE_FILE.open(
        "r",
        encoding="utf-8"
    ) as file:

        baseline = json.load(file)

    if not isinstance(baseline, dict):

        raise ValueError("Invalid baseline format")

    listeners = baseline.get("listeners")

    if not isinstance(listeners, dict):

        raise ValueError("Invalid listener records")

    if baseline.get("total_listeners") != len(listeners):

        raise ValueError("Listener count mismatch")

    required_fields = {
        "protocol",
        "family",
        "local_ip",
        "local_port",
        "scope",
        "processes"
    }

    for key, listener in listeners.items():

        if not isinstance(listener, dict):

            raise ValueError(
                f"Invalid listener record: {key}"
            )

        if not required_fields.issubset(listener):

            raise ValueError(
                f"Missing listener fields: {key}"
            )

        if not isinstance(listener["processes"], list):

            raise ValueError(
                f"Invalid process information: {key}"
            )

    return baseline


def main():

    print("[+] ThreadWatch Listening Port Baseline Manager")
    print("[+] Protocol: TCP")
    print()

    try:

        if BASELINE_FILE.exists():

            print("[INFO] Listening port baseline already exists")
            print("[INFO] Existing baseline preserved")

        else:

            create_baseline()

            print("[+] Listening port baseline created successfully")

        baseline = load_baseline()

        print("[+] Baseline verification successful")

        print(
            "[+] Created at:",
            baseline["created_at"]
        )

        print(
            "[+] Total listening endpoints:",
            baseline["total_listeners"]
        )

        print(
            "[+] Baseline location:",
            BASELINE_FILE
        )

        print()

        for listener in baseline["listeners"].values():

            print("IP:", listener["local_ip"])
            print("Port:", listener["local_port"])
            print("Scope:", listener["scope"])

            for process in listener["processes"]:

                print(
                    "Process:",
                    process["process_name"]
                )

                if process["process_name"] == "Unknown":

                    print(
                        "[REVIEW] Process ownership unavailable"
                    )

            print("-" * 50)

    except (OSError, ValueError, KeyError) as error:

        print(
            "[ERROR] Baseline operation failed:",
            error
        )


if __name__ == "__main__":
    main()

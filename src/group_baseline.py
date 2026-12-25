import json
import os
import tempfile

from pathlib import Path
from datetime import datetime

from .group_collector import (
    collect_groups,
    PRIVILEGED_GROUPS
)


BASE_DIR = Path(__file__).resolve().parent.parent

BASELINE_DIR = BASE_DIR / "baselines"

BASELINE_FILE = BASELINE_DIR / "group_baseline.json"


def create_baseline():

    BASELINE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    groups = collect_groups()

    sensitive_groups = [
        name for name in PRIVILEGED_GROUPS
        if name in groups
    ]

    baseline = {
        "version": 1,
        "created_at": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "total_groups": len(groups),
        "sensitive_groups_present": len(sensitive_groups),
        "sensitive_groups_configured": len(
            PRIVILEGED_GROUPS
        ),
        "groups": groups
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
            "Group baseline does not exist"
        )

    with BASELINE_FILE.open(
        "r",
        encoding="utf-8"
    ) as file:

        baseline = json.load(file)

    if not isinstance(baseline, dict):

        raise ValueError(
            "Invalid baseline format"
        )

    groups = baseline.get("groups")

    if not isinstance(groups, dict) or not groups:

        raise ValueError(
            "Invalid group records"
        )

    if baseline.get("total_groups") != len(groups):

        raise ValueError(
            "Group count mismatch"
        )

    required_fields = {
        "name",
        "gid",
        "primary_members",
        "supplementary_members",
        "members",
        "privileged",
        "severity"
    }

    for name, group in groups.items():

        if not isinstance(group, dict):

            raise ValueError(
                f"Invalid group record: {name}"
            )

        if not required_fields.issubset(group):

            raise ValueError(
                f"Missing group fields: {name}"
            )

        if group["name"] != name:

            raise ValueError(
                f"Group name mismatch: {name}"
            )

        if not isinstance(group["members"], list):

            raise ValueError(
                f"Invalid membership list: {name}"
            )

    return baseline


def main():

    print("[+] ThreadWatch Group Baseline Manager")
    print("[+] Source: /etc/group and /etc/passwd")
    print()

    try:

        if BASELINE_FILE.exists():

            print("[INFO] Group baseline already exists")
            print("[INFO] Existing baseline preserved")

        else:

            create_baseline()

            print("[+] Group baseline created successfully")

        baseline = load_baseline()

        print("[+] Baseline verification successful")

        print(
            "[+] Created at:",
            baseline["created_at"]
        )

        print(
            "[+] Total groups:",
            baseline["total_groups"]
        )

        print(
            "[+] Sensitive groups present:",
            baseline["sensitive_groups_present"]
        )

        print(
            "[+] Sensitive groups configured:",
            baseline["sensitive_groups_configured"]
        )

        print(
            "[+] Baseline location:",
            BASELINE_FILE
        )

    except (OSError, ValueError, KeyError) as error:

        print(
            "[ERROR] Baseline operation failed:",
            error
        )


if __name__ == "__main__":
    main()

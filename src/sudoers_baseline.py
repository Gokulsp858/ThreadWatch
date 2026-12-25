import json
import os
import tempfile

from pathlib import Path
from datetime import datetime

from .sudoers_collector import (
    collect_sudoers,
    SUDOERS_FILE,
    SUDOERS_DIR
)


BASE_DIR = Path(__file__).resolve().parent.parent

BASELINE_DIR = BASE_DIR / "baselines"

BASELINE_FILE = BASELINE_DIR / "sudoers_baseline.json"


def validate_files(files):

    if not isinstance(files, dict) or not files:

        raise ValueError("Invalid metadata records")

    if str(SUDOERS_FILE) not in files:

        raise ValueError("Main sudoers file missing")

    if str(SUDOERS_DIR) not in files:

        raise ValueError("Sudoers directory missing")

    required_fields = {
        "path",
        "name",
        "type",
        "uid",
        "gid",
        "permissions",
        "size",
        "inode",
        "device",
        "mtime_ns",
        "ctime_ns",
        "modified"
    }

    for path, info in files.items():

        if not isinstance(info, dict):

            raise ValueError(
                f"Invalid metadata: {path}"
            )

        if not required_fields.issubset(info):

            raise ValueError(
                f"Missing metadata fields: {path}"
            )

        if info["path"] != path:

            raise ValueError(
                f"Path mismatch: {path}"
            )

    if files[str(SUDOERS_FILE)]["type"] != "REGULAR":

        raise ValueError("Unexpected sudoers file type")

    if files[str(SUDOERS_DIR)]["type"] != "DIRECTORY":

        raise ValueError("Unexpected directory type")


def create_baseline():

    BASELINE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    files = collect_sudoers()

    validate_files(files)

    baseline = {
        "version": 1,
        "monitoring_mode": "metadata",
        "created_at": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "total_paths": len(files),
        "files": files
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
            "Sudoers baseline does not exist"
        )

    with BASELINE_FILE.open(
        "r",
        encoding="utf-8"
    ) as file:

        baseline = json.load(file)

    if not isinstance(baseline, dict):

        raise ValueError("Invalid baseline format")

    files = baseline.get("files")

    validate_files(files)

    if baseline.get("total_paths") != len(files):

        raise ValueError("Baseline path count mismatch")

    return baseline


def main():

    print("[+] ThreadWatch Sudoers Baseline Manager")
    print("[+] Monitoring mode: Metadata")
    print()

    try:

        if BASELINE_FILE.exists():

            print("[INFO] Sudoers baseline already exists")
            print("[INFO] Existing baseline preserved")

        else:

            create_baseline()

            print("[+] Sudoers baseline created successfully")

        baseline = load_baseline()

        print("[+] Baseline verification successful")

        print(
            "[+] Created at:",
            baseline["created_at"]
        )

        print(
            "[+] Total monitored paths:",
            baseline["total_paths"]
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

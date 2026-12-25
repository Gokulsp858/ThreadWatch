import json
import os
import tempfile

from pathlib import Path
from datetime import datetime

from .account_collector import collect_accounts


BASE_DIR = Path(__file__).resolve().parent.parent

BASELINE_DIR = BASE_DIR / "baselines"

BASELINE_FILE = BASELINE_DIR / "account_baseline.json"


def create_baseline():

    BASELINE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    accounts = collect_accounts()

    baseline = {
        "version": 1,
        "created_at": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "total_accounts": len(accounts),
        "accounts": accounts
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

        # Create baseline without overwriting an existing one
        os.link(temp_path, BASELINE_FILE)

    finally:

        if temp_path is not None:
            temp_path.unlink(missing_ok=True)

    return baseline


def load_baseline():

    if not BASELINE_FILE.exists():

        raise FileNotFoundError(
            "Account baseline does not exist"
        )

    with BASELINE_FILE.open(
        "r",
        encoding="utf-8"
    ) as file:

        baseline = json.load(file)

    if not isinstance(baseline, dict):
        raise ValueError("Invalid baseline format")

    accounts = baseline.get("accounts")

    if not isinstance(accounts, dict) or not accounts:
        raise ValueError("Invalid account records")

    if baseline.get("total_accounts") != len(accounts):
        raise ValueError("Account count mismatch")

    return baseline


def main():

    print("[+] ThreadWatch Account Baseline Manager")
    print("[+] Source: /etc/passwd")
    print()

    try:

        if BASELINE_FILE.exists():

            print("[INFO] Account baseline already exists")
            print("[INFO] Existing baseline preserved")

        else:

            create_baseline()

            print("[+] Account baseline created successfully")

        baseline = load_baseline()

        print("[+] Baseline verification successful")

        print(
            "[+] Created at:",
            baseline["created_at"]
        )

        print(
            "[+] Total accounts:",
            baseline["total_accounts"]
        )

        print(
            "[+] Baseline location:",
            BASELINE_FILE
        )

    except (OSError, ValueError, KeyError) as error:

        print("[ERROR] Baseline operation failed:", error)


if __name__ == "__main__":
    main()

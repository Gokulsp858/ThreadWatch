
import hashlib
import json
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent.parent

MONITOR_DIR = BASE_DIR / "monitored_files"

BASELINE_FILE = BASE_DIR / "baselines" / "fim_baseline.json"


def calculate_hash(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        while chunk := file.read(4096):
            sha256.update(chunk)

    return sha256.hexdigest()


def create_baseline():

    if BASELINE_FILE.exists():
        print("[!] Baseline already exists.")
        print("[!] Refusing to overwrite trusted baseline.")
        return

    baseline = {
        "created_at": datetime.now().astimezone().isoformat(),
        "files": {}
    }

    print("[+] Creating file integrity baseline\n")

    for file_path in sorted(MONITOR_DIR.rglob("*")):

        if file_path.is_symlink():
            continue

        if file_path.is_file():

            relative_path = str(
                file_path.relative_to(MONITOR_DIR)
            )

            file_hash = calculate_hash(file_path)

            baseline["files"][relative_path] = file_hash

            print(f"[+] File: {relative_path}")
            print(f"    SHA-256: {file_hash}\n")

    BASELINE_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(BASELINE_FILE, "x") as file:

        json.dump(baseline, file, indent=4)

    print("[+] Baseline created successfully")
    print("[+] Total files:", len(baseline["files"]))
    print("[+] Saved to:", BASELINE_FILE)


if __name__ == "__main__":
    create_baseline()

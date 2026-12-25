import json
import os
import re
import tempfile

from pathlib import Path
from datetime import datetime


BASE_DIR = Path(__file__).resolve().parent.parent
STATE_DIR = BASE_DIR / "state"

STATE_VERSION = 1


class StateManager:

    def __init__(self, name, directory=None):

        if not re.fullmatch(r"[a-zA-Z0-9_-]+", name):
            raise ValueError("Invalid state name")

        self.name = name

        self.directory = (
            Path(directory)
            if directory is not None
            else STATE_DIR
        )

        self.directory.mkdir(
            parents=True,
            exist_ok=True,
            mode=0o700
        )

        self.path = self.directory / f"{name}.json"

    def load(self):

        try:
            with self.path.open("r", encoding="utf-8") as file:
                data = json.load(file)

        except FileNotFoundError:
            return set()

        if not isinstance(data, dict):
            raise ValueError("Invalid state format")

        if data.get("version") != STATE_VERSION:
            raise ValueError("Unsupported state version")

        if data.get("monitor") != self.name:
            raise ValueError("Monitor name mismatch")

        entries = data.get("active_alerts")

        if not isinstance(entries, list):
            raise ValueError("Invalid active alert data")

        restored = set()

        for entry in entries:

            if (
                not isinstance(entry, list)
                or not entry
                or not all(
                    type(value) in (str, int)
                    for value in entry
                )
            ):
                raise ValueError("Invalid alert key")

            restored.add(tuple(entry))

        return restored

    def save(self, active_alerts):

        entries = []

        for key in active_alerts:

            if (
                not isinstance(key, tuple)
                or not key
                or not all(
                    type(value) in (str, int)
                    for value in key
                )
            ):
                raise ValueError("Invalid alert key")

            entries.append(list(key))

        data = {
            "version": STATE_VERSION,
            "monitor": self.name,
            "updated_at": datetime.now().astimezone().isoformat(
                timespec="seconds"
            ),
            "active_alerts": sorted(
                entries,
                key=lambda entry: json.dumps(entry)
            )
        }

        temporary_path = None

        try:

            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.directory,
                prefix=f".{self.name}_",
                suffix=".tmp",
                delete=False
            ) as file:

                temporary_path = Path(file.name)

                json.dump(
                    data,
                    file,
                    indent=4
                )

                file.flush()
                os.fsync(file.fileno())

            os.replace(temporary_path, self.path)

            directory_fd = os.open(
                self.directory,
                os.O_RDONLY | os.O_DIRECTORY
            )

            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)

        finally:

            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)


def main():

    print("[+] ThreadWatch Persistent State Manager")
    print("[+] State directory:", STATE_DIR)
    print("[+] State version:", STATE_VERSION)

    STATE_DIR.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700
    )

    files = sorted(STATE_DIR.glob("*.json"))

    if not files:
        print("[INFO] No saved monitor states found")

    for path in files:

        try:

            manager = StateManager(path.stem)
            alerts = manager.load()

            print(
                f"[OK] {path.name} | "
                f"Active alerts: {len(alerts)}"
            )

        except (OSError, ValueError) as error:

            print(f"[ERROR] {path.name}: {error}")

    print("[+] Total state files:", len(files))


if __name__ == "__main__":
    main()

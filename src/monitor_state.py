import json
from hashlib import sha256
from .state_manager import StateManager


class Snapshot:

    def __init__(self, name, baseline):

        self.store = StateManager(name)

        raw = json.dumps(
            baseline,
            sort_keys=True
        ).encode()

        self.tag = sha256(raw).hexdigest()
        self.previous = baseline
        self.saved = False

        try:

            rows = self.store.load()

            if rows:

                (record,) = rows
                tag, data = record

                if tag == self.tag:

                    value = json.loads(data)

                    if not isinstance(value, type(baseline)):
                        raise ValueError("Invalid snapshot type")

                    self.previous = value
                    self.saved = True

                    print("[+] Restored state:", name)

        except (ValueError, TypeError, OSError) as error:

            print("[WARNING] Using baseline", name, error)

    def advance(self, current):

        if not self.saved or current != self.previous:

            data = json.dumps(
                current,
                sort_keys=True,
                allow_nan=False
            )

            if json.loads(data) != current:
                raise ValueError(
                    "Snapshot cannot round-trip through JSON"
                )

            self.store.save({(self.tag, data)})

            self.saved = True

        self.previous = current

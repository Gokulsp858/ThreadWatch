import json

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

CONFIG_FILE = BASE_DIR / "config" / "mitre_mapping.json"


class MitreMapper:

    def __init__(self):

        with CONFIG_FILE.open(
            "r",
            encoding="utf-8"
        ) as file:

            self.mapping = json.load(file)

        self.exact = self.mapping["exact"]
        self.prefix = self.mapping["prefix"]

    def get_mapping(self, event):

        if not isinstance(event, str):
            return None

        # Exact event matching

        if event in self.exact:

            return self.exact[event]

        # Dynamic event matching

        for prefix, mapping in self.prefix.items():

            if event.startswith(prefix):

                return mapping

        return None

    def enrich_alert(self, alert):

        enriched = alert.copy()

        event = alert.get("event", "")

        mapping = self.get_mapping(event)

        if mapping:

            technique_id = mapping["id"]

            technique_path = technique_id.replace(".", "/")

            enriched["mitre_id"] = technique_id

            enriched["mitre_technique"] = mapping["name"]

            enriched["mitre_tactic"] = ", ".join(
                mapping["tactics"]
            )

            enriched["mitre_url"] = (
                "https://attack.mitre.org/techniques/"
                f"{technique_path}/"
            )

            enriched["mitre_status"] = "Candidate"

        else:

            enriched["mitre_id"] = None
            enriched["mitre_technique"] = None
            enriched["mitre_tactic"] = None
            enriched["mitre_url"] = None
            enriched["mitre_status"] = "Unmapped"

        return enriched

    def enrich_alerts(self, alerts):

        return [
            self.enrich_alert(alert)
            for alert in alerts
        ]


def main():

    from .database import get_alerts

    print("[+] ThreadWatch MITRE ATT&CK Mapper")
    print("[+] Loading MITRE configuration\n")

    try:

        mapper = MitreMapper()

        alerts = get_alerts()

        enriched = mapper.enrich_alerts(alerts)

        mapped_count = 0
        unmapped_count = 0

        for alert in enriched:

            if alert["mitre_id"]:

                mapped_count += 1

                print("Event:", alert["event"])
                print("Severity:", alert["severity"])
                print("MITRE ID:", alert["mitre_id"])

                print(
                    "Technique:",
                    alert["mitre_technique"]
                )

                print(
                    "Tactic:",
                    alert["mitre_tactic"]
                )

                print(
                    "Status:",
                    alert["mitre_status"]
                )

                print(
                    "Reference:",
                    alert["mitre_url"]
                )

                print("-" * 60)

            else:

                unmapped_count += 1

        print("[+] Total database alerts:", len(alerts))
        print("[+] Mapped alerts:", mapped_count)
        print("[+] Unmapped alerts:", unmapped_count)

        print(
            "[+] Exact mapping rules:",
            len(mapper.exact)
        )

        print(
            "[+] Prefix mapping rules:",
            len(mapper.prefix)
        )

    except (OSError, ValueError, KeyError) as error:

        print("[ERROR] MITRE mapping failed:", error)


if __name__ == "__main__":
    main()

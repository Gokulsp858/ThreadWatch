import unittest

from copy import deepcopy
from .mitre_mapper import MitreMapper


class TestMitreMapper(unittest.TestCase):

    def setUp(self):

        self.mapper = MitreMapper()

    def create_alert(self, event):

        return {
            "id": 101,
            "event": event,
            "source": "test_source",
            "severity": "HIGH",
            "count": 3,
            "status": "New"
        }

    def test_ssh_brute_force(self):

        alert = self.create_alert(
            "Repeated failed SSH login attempts"
        )

        result = self.mapper.enrich_alert(alert)

        self.assertEqual(result["mitre_id"], "T1110")

        self.assertEqual(
            result["mitre_technique"],
            "Brute Force"
        )

        self.assertEqual(
            result["mitre_tactic"],
            "Credential Access"
        )

    def test_sudo_failure(self):

        alert = self.create_alert(
            "Repeated Sudo Authentication Failures"
        )

        result = self.mapper.enrich_alert(alert)

        self.assertEqual(result["mitre_id"], "T1110")

    def test_sudo_correlation(self):

        alert = self.create_alert(
            "Successful Sudo After Repeated Failures"
        )

        result = self.mapper.enrich_alert(alert)

        self.assertEqual(
            result["mitre_id"],
            "T1548.003"
        )

        self.assertEqual(
            result["mitre_tactic"],
            "Privilege Escalation"
        )

    def test_account_creation(self):

        alert = self.create_alert(
            "New User Account Created"
        )

        result = self.mapper.enrich_alert(alert)

        self.assertEqual(
            result["mitre_id"],
            "T1136.001"
        )

    def test_uid_zero_change(self):

        alert = self.create_alert(
            "Account Changed to UID 0"
        )

        result = self.mapper.enrich_alert(alert)

        self.assertEqual(result["mitre_id"], "T1098")

    def test_privileged_group(self):

        alert = self.create_alert(
            "User Added to Privileged Group"
        )

        result = self.mapper.enrich_alert(alert)

        self.assertEqual(
            result["mitre_id"],
            "T1098.007"
        )

    def test_dynamic_port_scan(self):

        for ip in [
            "192.168.56.16",
            "192.168.56.21",
            "10.0.2.15"
        ]:

            with self.subTest(ip=ip):

                alert = self.create_alert(
                    f"Possible TCP Port Scan against {ip}"
                )

                result = self.mapper.enrich_alert(alert)

                self.assertEqual(
                    result["mitre_id"],
                    "T1046"
                )

    def test_unmapped_cpu_alert(self):

        alert = self.create_alert(
            "Sustained High CPU Usage"
        )

        result = self.mapper.enrich_alert(alert)

        self.assertIsNone(result["mitre_id"])

        self.assertEqual(
            result["mitre_status"],
            "Unmapped"
        )

    def test_unknown_event(self):

        alert = self.create_alert(
            "Unknown Security Event"
        )

        result = self.mapper.enrich_alert(alert)

        self.assertIsNone(result["mitre_id"])
        self.assertIsNone(result["mitre_url"])

    def test_missing_event(self):

        result = self.mapper.enrich_alert({})

        self.assertIsNone(result["mitre_id"])

    def test_invalid_event(self):

        result = self.mapper.get_mapping(None)

        self.assertIsNone(result)

    def test_technique_url(self):

        alert = self.create_alert(
            "Repeated failed SSH login attempts"
        )

        result = self.mapper.enrich_alert(alert)

        self.assertEqual(
            result["mitre_url"],
            "https://attack.mitre.org/techniques/T1110/"
        )

    def test_subtechnique_url(self):

        alert = self.create_alert(
            "Successful Sudo After Repeated Failures"
        )

        result = self.mapper.enrich_alert(alert)

        self.assertEqual(
            result["mitre_url"],
            "https://attack.mitre.org/techniques/T1548/003/"
        )

    def test_multiple_tactics(self):

        alert = self.create_alert(
            "User Added to Privileged Group"
        )

        result = self.mapper.enrich_alert(alert)

        self.assertIn(
            "Persistence",
            result["mitre_tactic"]
        )

        self.assertIn(
            "Privilege Escalation",
            result["mitre_tactic"]
        )

    def test_original_alert_preserved(self):

        alert = self.create_alert(
            "New User Account Created"
        )

        original = deepcopy(alert)

        self.mapper.enrich_alert(alert)

        self.assertEqual(alert, original)

    def test_batch_enrichment(self):

        alerts = [
            self.create_alert(
                "Repeated failed SSH login attempts"
            ),
            self.create_alert(
                "New User Account Created"
            ),
            self.create_alert(
                "Sustained High Memory Usage"
            )
        ]

        results = self.mapper.enrich_alerts(alerts)

        self.assertEqual(len(results), 3)
        self.assertEqual(results[0]["mitre_id"], "T1110")
        self.assertEqual(results[1]["mitre_id"], "T1136.001")
        self.assertIsNone(results[2]["mitre_id"])

    def test_candidate_classification(self):

        alert = self.create_alert(
            "Account Changed to UID 0"
        )

        result = self.mapper.enrich_alert(alert)

        self.assertEqual(
            result["mitre_status"],
            "Candidate"
        )

    def test_empty_alert_list(self):

        results = self.mapper.enrich_alerts([])

        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()

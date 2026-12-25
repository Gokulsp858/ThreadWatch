import unittest
from .cpu_detector import CPUDetector


class TestCPUDetector(unittest.TestCase):

    def setUp(self):
        self.detector = CPUDetector()

    def simulate_process(self, cpu):
        return [{
            "pid": 5001,
            "name": "test_process",
            "cpu_percent": cpu,
            "create_time": 1000.0
        }]

    def test_sustained_cpu(self):

        readings = [20, 85, 90, 95, 92, 15, 85, 90, 95]

        expected = [0, 0, 0, 1, 0, 0, 0, 0, 1]

        for cycle, (cpu, expected_count) in enumerate(
            zip(readings, expected), start=1
        ):

            alerts = self.detector.detect(
                self.simulate_process(cpu)
            )

            print(
                f"Cycle {cycle} | "
                f"CPU: {cpu}% | "
                f"Alerts: {len(alerts)}"
            )

            self.assertEqual(
                len(alerts), expected_count
            )

            for alert in alerts:

                self.assertEqual(
                    alert["severity"], "MEDIUM"
                )

                self.assertEqual(alert["count"], 3)

                print(
                    f"[{alert['severity']}] "
                    f"{alert['event']}"
                )


if __name__ == "__main__":
    unittest.main()

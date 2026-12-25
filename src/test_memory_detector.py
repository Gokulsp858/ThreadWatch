import unittest
from .memory_detector import MemoryDetector


class TestMemoryDetector(unittest.TestCase):

    def setUp(self):
        self.detector = MemoryDetector()

    def simulate_process(self, memory):
        return [{
            "pid": 6001,
            "name": "test_process",
            "memory_percent": memory,
            "create_time": 1000.0
        }]

    def test_sustained_memory(self):

        readings = [5, 22, 25, 30, 28, 10, 21, 24, 27]

        expected = [0, 0, 0, 1, 0, 0, 0, 0, 1]

        for cycle, (memory, expected_count) in enumerate(
            zip(readings, expected), start=1
        ):

            alerts = self.detector.detect(
                self.simulate_process(memory)
            )

            print(
                f"Cycle {cycle} | "
                f"Memory: {memory}% | "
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

    def test_threshold_boundary(self):

        for _ in range(2):
            alerts = self.detector.detect(
                self.simulate_process(20.0)
            )
            self.assertEqual(len(alerts), 0)

        alerts = self.detector.detect(
            self.simulate_process(20.0)
        )

        self.assertEqual(len(alerts), 1)

    def test_process_disappears(self):

        self.detector.detect(self.simulate_process(25))
        self.detector.detect(self.simulate_process(25))

        self.detector.detect([])

        alerts = self.detector.detect(
            self.simulate_process(25)
        )

        self.assertEqual(len(alerts), 0)

    def test_pid_reuse(self):

        self.detector.detect(self.simulate_process(25))
        self.detector.detect(self.simulate_process(25))

        new_process = self.simulate_process(25)
        new_process[0]["create_time"] = 2000.0

        alerts = self.detector.detect(new_process)

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()

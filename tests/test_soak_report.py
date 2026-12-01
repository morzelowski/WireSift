import unittest

from benchmarks.soak import _exit_status, _memory_report, _release_criteria


class SoakReportTests(unittest.TestCase):
    def test_pilot_report_counts_missing_slots_and_leaves_release_criteria_open(self):
        memory = _memory_report([(0, 100, 50), (1, 1_000_000_100, None)], 3)
        self.assertEqual(memory["run"], {
            "expected_samples": 3, "observed_samples": 1, "missing_samples": 2, "p95_kib": 50,
        })
        report = {"settings": {"profile": "pilot"}, "memory": memory, "interruptions": [], "interrupted": False}
        report["release_criteria"] = _release_criteria(report)
        self.assertTrue(all(result is None for result in report["release_criteria"].values()))
        self.assertEqual(_exit_status(report), 0)

    def test_release_thresholds_and_incomplete_memory_sample(self):
        planned = 2_880_000
        report = {
            "settings": {"profile": "release", "duration_seconds": 28_800, "requests_per_second": 100},
            "interruptions": [], "interrupted": False,
            "load": {"offered": planned, "completed": planned, "client_errors": {}},
            "memory": {
                "run": {"observed_samples": 28_800, "expected_samples": 28_800, "p95_kib": 384 * 1024},
                "hour_two": {"observed_samples": 3_600, "expected_samples": 3_600},
                "hour_eight": {"observed_samples": 3_600, "expected_samples": 3_600},
                "hour_two_to_eight_growth_kib": 32 * 1024,
            },
            "persistence": {
                "persisted_measured_rows": planned, "persisted_duplicates": 0, "successful_unpersisted": 0,
                "persisted_without_success": 0, "unrecognized_rows": 0,
            },
            "capture": {"saved": planned, "failed": 0, "skipped": 0, "writer_failed": False, "write_failures": 0},
        }
        report["release_criteria"] = _release_criteria(report)
        self.assertTrue(all(report["release_criteria"].values()))
        self.assertEqual(_exit_status(report), 0)
        report["memory"]["run"]["observed_samples"] -= 1
        report["memory"]["hour_two_to_eight_growth_kib"] += 1
        report["persistence"]["persisted_duplicates"] = 1
        report["release_criteria"] = _release_criteria(report)
        self.assertEqual(report["release_criteria"], {
            "total_rss_p95": None, "rss_growth": False, "request_and_capture_completeness": False,
        })
        self.assertEqual(_exit_status(report), 1)
        report["interrupted"] = True
        self.assertEqual(_exit_status(report), 130)

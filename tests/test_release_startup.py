import subprocess
from types import SimpleNamespace
import unittest

from MeasureReleaseStartup import benchmark


class StartupBenchmarkTests(unittest.TestCase):
    def test_runs_only_non_collecting_commands_and_reports_statistics(self):
        calls = []
        durations = iter([0, 0, 0.001, 0.01, 0.014, 0.02, 0.028, 0.03, 0.048])

        def run(argv, **kwargs):
            calls.append(argv)
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
            self.assertGreater(kwargs["timeout"], 0)
            return SimpleNamespace(returncode=0)

        result = benchmark("emi.exe", 2, 5, run=run, clock=lambda: next(durations))
        self.assertEqual(calls, [["emi.exe", "modules"]] * 2 +
                         [["emi.exe", "plan", "--profile", "quick"]] * 2)
        self.assertEqual(result["cases"]["modules"],
                         {"samples": 2, "median_ms": 2.5, "p95_nearest_rank_ms": 4.0})
        self.assertEqual(result["cases"]["quick_plan"]["p95_nearest_rank_ms"], 18.0)

    def test_nonzero_exit_aborts(self):
        with self.assertRaisesRegex(RuntimeError, "modules exited with code 2"):
            benchmark("emi.exe", 1, 5, run=lambda *a, **k: SimpleNamespace(returncode=2))

    def test_timeout_aborts(self):
        def run(argv, **kwargs):
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        with self.assertRaises(subprocess.TimeoutExpired):
            benchmark("emi.exe", 1, 5, run=run)

    def test_overall_budget_checked_before_starting_process(self):
        ticks = iter([0, 120])
        with self.assertRaises(TimeoutError):
            benchmark("emi.exe", 1, 5, run=lambda *a, **k: self.fail("unexpected launch"),
                      clock=lambda: next(ticks))

    def test_rejects_out_of_range_parameters(self):
        for repeats, timeout in [(0, 5), (26, 5), (1, 0), (1, 11)]:
            with self.subTest(repeats=repeats, timeout=timeout), self.assertRaises(ValueError):
                benchmark("emi.exe", repeats, timeout, run=lambda *a, **k: self.fail("unexpected launch"))


if __name__ == "__main__":
    unittest.main()

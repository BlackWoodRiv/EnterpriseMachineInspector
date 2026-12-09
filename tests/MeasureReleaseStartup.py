"""Measure EMI process startup plus non-collecting CLI work (Python 3.9+)."""
import argparse
import json
import math
from pathlib import Path
import statistics
import subprocess
import sys
import time

CASES = {"modules": ("modules",), "quick_plan": ("plan", "--profile", "quick")}


def benchmark(executable, repeats, timeout, *, run=subprocess.run, clock=time.perf_counter):
    if not 1 <= repeats <= 25 or not 1 <= timeout <= 10:
        raise ValueError("Expected 1–25 repetitions and a timeout of 1–10 seconds")
    start = clock()
    cases = {}
    for name, args in CASES.items():
        durations = []
        for _ in range(repeats):
            before = clock()
            budget = 120 - (before - start)
            if budget <= 0:
                raise TimeoutError("Benchmark exceeded its 120-second budget")
            result = run([str(executable), *args], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         timeout=min(timeout, budget), check=False)
            elapsed_ms = (clock() - before) * 1000
            if result.returncode != 0:
                raise RuntimeError(f"{name} exited with code {result.returncode}")
            durations.append(elapsed_ms)
        ordered = sorted(durations)
        cases[name] = {
            "samples": repeats,
            "median_ms": round(statistics.median(ordered), 3),
            "p95_nearest_rank_ms": round(ordered[math.ceil(0.95 * repeats) - 1], 3),
        }
    return {"schema_version": 1, "scope": "non_collecting_cli", "cases": cases}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True, help="Trusted local EMI executable")
    parser.add_argument("--repeats", type=int, default=10)
    parser.add_argument("--timeout", type=int, default=5, help="Per-invocation limit in seconds")
    args = parser.parse_args()
    try:
        executable = args.executable.resolve(strict=True)
        if not executable.is_file():
            raise ValueError("Expected an executable file")
        print(json.dumps(benchmark(executable, args.repeats, args.timeout), indent=2))
    except subprocess.TimeoutExpired:
        print("An EMI invocation timed out; no measurement was produced.", file=sys.stderr)
        return 1
    except (ValueError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
        return 1
    except OSError:
        print("Could not run the benchmark or open the trusted executable.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

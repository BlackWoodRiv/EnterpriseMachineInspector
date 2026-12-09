"""Exercise emi review using an existing synthetic EMI.Tests summary."""

import argparse
from collections import Counter
from copy import deepcopy
import csv
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile


STATUSES = ("Success", "Partial", "Skipped", "NotSupported", "AccessDenied", "Failed", "Cancelled")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def write_bundle(directory, summary, summary_bytes):
    directory.mkdir()
    contents = {
        "summary.json": summary_bytes,
        "index.html": b"<!doctype html><title>Synthetic EMI report</title>\n",
    }
    artifacts = []
    checksum_lines = []
    for name, content in contents.items():
        (directory / name).write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        artifacts.append({"path": name, "sizeBytes": len(content), "sha256": digest})
        checksum_lines.append(f"{digest}  {name}\n")
    manifest = {key: summary[key] for key in ("schemaVersion", "scanId", "machineId", "profile")}
    manifest.update({"classification": "Internal", "artifacts": artifacts})
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (directory / "checksums.sha256").write_bytes("".join(checksum_lines).encode("ascii"))


def run_smoke(dotnet, emi, summary_bytes):
    summary = json.loads(summary_bytes)
    counts = Counter(run["result"]["status"] for run in summary["runs"])
    expected_coverage = {"status": summary["status"], "total": len(summary["runs"])}
    expected_coverage.update({status[0].lower() + status[1:]: counts[status] for status in STATUSES})
    expected_csv = [["module_id", "status"]] + sorted(
        [run["collector"]["id"], run["result"]["status"]] for run in summary["runs"]
    )
    require(bool(summary["runs"]) and summary["status"] == "Partial",
            "The supplied synthetic summary should exercise partial coverage")

    def review(*args):
        return subprocess.run([dotnet, str(emi), "review", *map(str, args)],
                              capture_output=True, text=True, timeout=30, check=False)

    with tempfile.TemporaryDirectory(prefix="emi-review-smoke-") as raw_root:
        root = Path(raw_root).resolve()
        good = root / "synthetic-review-private-directory"
        write_bundle(good, summary, summary_bytes)

        default = review("--report", good)
        explicit = review("--format", "json", "--report", good)
        require(default.returncode == explicit.returncode == 0, "Default and explicit JSON should exit 0")
        require(not default.stderr and not explicit.stderr, "Successful review must not write diagnostics")
        result = json.loads(default.stdout)
        require(result == json.loads(explicit.stdout), "Default review must match explicit JSON")
        require(set(result) == {"code", "classification", "coverage", "capacity"} and result["code"] == "Valid",
                "Review JSON must contain only the documented result fields")
        require(result["classification"] == "Internal", "Review must preserve synthetic report classification")
        require(result["coverage"] == expected_coverage, "Coverage must match only the actual run counts")
        require(result["capacity"] == {
            "warningPercent": 15, "criticalPercent": 5, "memory": "Unknown",
            "storage": {kind: 0 for kind in ("healthy", "warning", "critical", "unknown", "invalid")},
        }, "No capacity facts may be inferred when the fixture has no usable capacity evidence")
        require(all(marker not in default.stdout for marker in
                    (str(root), summary["scanId"], "synthetic-review-private-directory", "alert(1)")),
                "Review JSON must not echo report identity, directory, or raw observations")

        exported = review("--report", good, "--format", "coverage-csv")
        require(exported.returncode == 0 and not exported.stderr and
                list(csv.reader(io.StringIO(exported.stdout))) == expected_csv,
                "CSV must emit only the sorted module ID and status rows")

        capacity = deepcopy(summary)
        capacity_directory = root / "synthetic-capacity-private-directory"
        volume_id = "synthetic-private-volume-sentinel"
        fixture_timestamp = "2026-01-01T00:00:00+00:00"
        measurements = {
            "03": ("memory", "GlobalMemoryStatusEx",
                   {"usablePhysical": 8_765_432_100, "availablePhysical": 876_543_210}),
            "04": (volume_id, "System.IO.DriveInfo",
                   {"capacity": 7_766_554_400, "free": 109_876_543}),
        }
        run_map = {run["collector"]["id"]: run for run in capacity["runs"]}
        require(measurements.keys() <= run_map.keys(), "Capacity fixture requires modules 03 and 04")
        for module_id, (entity, source, fields) in measurements.items():
            observations = [
                {"entity": entity, "field": field, "value": value, "source": source,
                 "observedAtUtc": fixture_timestamp, "unit": "bytes", "valueStatus": "Present",
                 "evidenceType": "Observed", "confidence": "High", "classification": "Internal"}
                for field, value in fields.items()
            ]
            run_map[module_id]["result"] = {
                "status": "Success", "coverage": "Synthetic capacity evidence",
                "observations": observations, "errorCode": None,
            }
        write_bundle(capacity_directory, capacity, json.dumps(capacity).encode("utf-8"))
        capacity_review = review("--report", capacity_directory)
        require(capacity_review.returncode == 0 and not capacity_review.stderr,
                "Verified capacity fixture must review successfully")
        require(json.loads(capacity_review.stdout)["capacity"] == {
            "warningPercent": 15, "criticalPercent": 5, "memory": "Warning",
            "storage": {"healthy": 0, "warning": 0, "critical": 1, "unknown": 0, "invalid": 0},
        }, "Review must normalize unsigned RAM and signed disk measurements into safe statuses")
        hidden = [volume_id, str(capacity_directory), capacity["scanId"], "GlobalMemoryStatusEx",
                  "System.IO.DriveInfo", "usablePhysical", "availablePhysical"]
        hidden.extend(str(value) for _, _, fields in measurements.values() for value in fields.values())
        hidden.extend(run_map[module_id]["runId"] for module_id in measurements)
        require(all(marker not in capacity_review.stdout for marker in hidden),
                "Capacity review must not expose values, sources, volume identity or run IDs")

        tampered = root / "same-size-tampered"
        write_bundle(tampered, summary, summary_bytes)
        target = tampered / "summary.json"
        # Leading JSON whitespace remains valid JSON but changes the hash without changing size.
        changed = bytearray(summary_bytes)
        position = next(i for i, byte in enumerate(changed) if byte in (9, 10, 13, 32))
        changed[position] = 9 if changed[position] != 9 else 32
        target.write_bytes(changed)
        require(target.stat().st_size == len(summary_bytes), "Tampered fixture must remain the same size")
        bad_json = review("--report", tampered)
        require(bad_json.returncode == 4 and json.loads(bad_json.stdout) == {"code": "ArtifactHashMismatch"},
                "Invalid bundle must return an integrity code without preview data")
        bad_csv = review("--report", tampered, "--format", "coverage-csv")
        require(bad_csv.returncode == 4 and not bad_csv.stdout and
                json.loads(bad_csv.stderr) == {"code": "ArtifactHashMismatch"},
                "Invalid bundle must emit no CSV header or rows")

        for args in ((), ("--report",), ("--format", "json"), ("--report", good, "--format", "xml"),
                     ("--report", good, "--report", good), ("--report", "--bogus")):
            require(review(*args).returncode == 2, "Invalid review arguments must exit 2")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", required=True, type=Path, help="Synthetic output of EMI.Tests --emit-summary")
    parser.add_argument("--emi", required=True, type=Path, help="Path to the Release emi.dll")
    parser.add_argument("--dotnet", default="dotnet", help="dotnet executable; defaults to PATH")
    args = parser.parse_args()
    with args.summary.open("rb") as source:
        summary = source.read(16 * 1024 * 1024 + 1)
    require(0 < len(summary) <= 16 * 1024 * 1024, "Expected a bounded synthetic summary")
    run_smoke(args.dotnet, args.emi.resolve(strict=True), summary)
    print("Review fixture smoke passed: aggregate JSON, minimal CSV, capacity assessment, same-size tamper and invalid arguments.")


if __name__ == "__main__":
    main()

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
import zipfile
import xml.etree.ElementTree as ET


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
    def coverage_rows(document):
        return sorted((run["collector"]["id"], run["result"]["status"]) for run in document["runs"])

    def expected_text(document):
        return "Module  Status\n------  ------\n" + "".join(
            f"{module_id}      {status}\n" for module_id, status in coverage_rows(document)
        )

    def expected_ndjson(document):
        return "".join(
            json.dumps({"moduleId": module_id, "status": status}, separators=(",", ":")) + "\n"
            for module_id, status in coverage_rows(document)
        ).encode("ascii")

    expected_csv = [["module_id", "status"]] + [list(row) for row in coverage_rows(summary)]
    require(bool(summary["runs"]) and summary["status"] == "Partial",
            "The supplied synthetic summary should exercise partial coverage")

    def review(*args, raw=False):
        return subprocess.run([dotnet, str(emi), "review", *map(str, args)],
                              capture_output=True, text=not raw, timeout=30, check=False)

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

        # Force reverse catalog order so exact output independently tests sorting.
        shuffled = deepcopy(summary)
        shuffled["runs"] = sorted(shuffled["runs"], key=lambda run: run["collector"]["id"], reverse=True)
        shuffled_path = root / "reverse-ordered-module-fixture"
        write_bundle(shuffled_path, shuffled, json.dumps(shuffled).encode("utf-8"))
        exported_text = review("--report", shuffled_path, "--format", "coverage-text")
        require(exported_text.returncode == 0 and not exported_text.stderr and
                exported_text.stdout == expected_text(shuffled),
                "Text must emit only the aligned heading and sorted module ID and status rows")

        exported_ndjson = review("--report", shuffled_path, "--format", "coverage-ndjson", raw=True)
        require(exported_ndjson.returncode == 0 and not exported_ndjson.stderr and
                exported_ndjson.stdout == expected_ndjson(shuffled),
                "NDJSON must emit only sorted module ID and status records with exact LF terminators")

        # Distinguish a valid single data row from no verified runs at the actual CLI.
        singleton = deepcopy(summary)
        singleton["runs"] = [run for run in singleton["runs"] if run["collector"]["id"] == "01"]
        require(len(singleton["runs"]) == 1, "The synthetic fixture requires exactly one module 01 run")
        singleton["runs"][0]["result"]["status"] = "Success"
        singleton["status"] = "Success"
        singleton_path = root / "single-module-success"
        write_bundle(singleton_path, singleton, json.dumps(singleton).encode("utf-8"))
        one_row = review("--report", singleton_path, "--format", "coverage-ndjson", raw=True)
        require(one_row.returncode == 0 and not one_row.stderr and
                one_row.stdout == b'{"moduleId":"01","status":"Success"}\n',
                "One verified run emits exactly one compact LF-terminated row, without BOM or heading")

        empty = deepcopy(summary)
        empty["runs"] = []
        empty_path = root / "empty-module-coverage"
        write_bundle(empty_path, empty, json.dumps(empty).encode("utf-8"))
        empty_review = review("--report", empty_path, "--format", "coverage-ndjson", raw=True)
        require(empty_review.returncode == 4 and empty_review.stdout == b"" and
                json.loads(empty_review.stderr) == {"code": "InvalidReviewCoverage"},
                "Empty verified coverage is rejected on stderr and emits zero stdout bytes")

        sparse = deepcopy(summary)
        selected = {run["collector"]["id"]: run for run in sparse["runs"]}
        sparse["runs"] = [selected["04"], selected["01"]]
        sparse["runs"][0]["result"]["status"] = "AccessDenied"
        sparse["runs"][1]["result"]["status"] = "Success"
        sparse_path = root / "sparse-coverage-parity"
        write_bundle(sparse_path, sparse, json.dumps(sparse).encode("utf-8"))
        exports = {fmt: review("--report", sparse_path, "--format", fmt, raw=True)
                   for fmt in ("json", "coverage-csv", "coverage-text", "coverage-ndjson")}
        require(all(item.returncode == 0 and not item.stderr for item in exports.values()),
                "All projections should read the same independently verified sparse bundle")
        expected_sparse = dict.fromkeys(("success", "partial", "skipped", "notSupported",
                                         "accessDenied", "failed", "cancelled"), 0)
        expected_sparse.update(status="Partial", total=2, success=1, accessDenied=1)
        require(json.loads(exports["json"].stdout)["coverage"] == expected_sparse,
                "Sparse coverage JSON retains explicit zeros and does not invent omitted modules")
        require(list(csv.reader(io.StringIO(exports["coverage-csv"].stdout.decode("ascii")))) ==
                [["module_id", "status"], ["01", "Success"], ["04", "AccessDenied"]] and
                exports["coverage-text"].stdout.decode("ascii").replace("\r\n", "\n") == expected_text(sparse) and
                exports["coverage-ndjson"].stdout == expected_ndjson(sparse),
                "All text projections report exactly the two observed statuses in canonical order")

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

        def require_bundle_error(directory, code):
            rejected = review("--report", directory)
            require(rejected.returncode == 4 and not rejected.stderr and
                    json.loads(rejected.stdout) == {"code": code},
                    f"JSON must fail closed with {code}")
            for format_name in ("coverage-csv", "coverage-text", "coverage-ndjson"):
                rejected_export = review("--report", directory, "--format", format_name)
                require(rejected_export.returncode == 4 and not rejected_export.stdout and
                        json.loads(rejected_export.stderr) == {"code": code},
                        f"{format_name} must fail closed without header or rows for {code}")

        require_bundle_error(empty_path, "InvalidReviewCoverage")

        # Rewrite both the artifact hashes and checksum list: these cases must exercise
        # review semantics after integrity verification, not the hash mismatch branch.
        inconsistent = deepcopy(summary)
        inconsistent["status"] = "Success"
        inconsistent_path = root / "inconsistent-coverage"
        write_bundle(inconsistent_path, inconsistent, json.dumps(inconsistent).encode("utf-8"))
        require_bundle_error(inconsistent_path, "InvalidReviewCoverage")

        different_id = deepcopy(summary)
        different_id["scanId"] = ("37cbb8c3-7ac4-4601-80c2-68fbfd004d99"
                                  if summary["scanId"] != "37cbb8c3-7ac4-4601-80c2-68fbfd004d99"
                                  else "1a54d345-42b0-45b7-9e97-0312b8131f17")
        identity_path = root / "different-summary-identity"
        write_bundle(identity_path, summary, json.dumps(different_id).encode("utf-8"))
        require_bundle_error(identity_path, "SnapshotIdentityMismatch")

        restricted = deepcopy(capacity)
        restricted_measurement = next(
            run["result"]["observations"][0]
            for run in restricted["runs"] if run["collector"]["id"] == "04"
        )
        restricted_measurement["classification"] = "Restricted"
        restricted_path = root / "restricted-observation"
        write_bundle(restricted_path, restricted, json.dumps(restricted).encode("utf-8"))
        restricted_json = review("--report", restricted_path)
        expected_restricted = {**json.loads(capacity_review.stdout), "classification": "Restricted"}
        require(restricted_json.returncode == 0 and not restricted_json.stderr and
                json.loads(restricted_json.stdout) == expected_restricted,
                "Restricted evidence must raise bundle classification without exposing the evidence")
        require(all(marker not in restricted_json.stdout for marker in hidden),
                "Restricted evidence must remain absent from aggregate JSON")

        restricted_text = review("--report", restricted_path, "--format", "coverage-text")
        require(restricted_text.returncode == 0 and not restricted_text.stderr and
                restricted_text.stdout == expected_text(restricted),
                "Restricted evidence must not add metadata or values to the text projection")

        restricted_ndjson = review("--report", restricted_path, "--format", "coverage-ndjson", raw=True)
        require(restricted_ndjson.returncode == 0 and not restricted_ndjson.stderr and
                restricted_ndjson.stdout == expected_ndjson(restricted) and
                all(marker.encode() not in restricted_ndjson.stdout for marker in hidden),
                "Restricted evidence must not add metadata or values to the NDJSON projection")

        tampered = root / "same-size-tampered"
        write_bundle(tampered, summary, summary_bytes)
        target = tampered / "summary.json"
        # Leading JSON whitespace remains valid JSON but changes the hash without changing size.
        changed = bytearray(summary_bytes)
        position = next(i for i, byte in enumerate(changed) if byte in (9, 10, 13, 32))
        changed[position] = 9 if changed[position] != 9 else 32
        target.write_bytes(changed)
        require(target.stat().st_size == len(summary_bytes), "Tampered fixture must remain the same size")
        require_bundle_error(tampered, "ArtifactHashMismatch")

        xlsx_parent = root / "xlsx-output"
        xlsx_parent.mkdir()
        original_names = sorted(path.name for path in restricted_path.iterdir())
        xlsx = review("--report", restricted_path, "--format", "coverage-xlsx", "--output", xlsx_parent)
        require(xlsx.returncode == 0 and not xlsx.stderr, "Verified coverage XLSX must export")
        exported_file = json.loads(xlsx.stdout)
        require(exported_file["code"] == "Exported" and exported_file["classification"] == "Restricted",
                "Workbook export must keep Restricted classification")
        xlsx_directory = Path(exported_file["output"])
        require(xlsx_directory.resolve().parent == xlsx_parent.resolve(),
                "Workbook must be written under a new caller-selected directory")
        workbook = xlsx_directory / "module-coverage.xlsx"
        digest = hashlib.sha256(workbook.read_bytes()).hexdigest()
        manifest = json.loads((xlsx_directory / "manifest.json").read_text(encoding="utf-8"))
        require(manifest == {
            "formatVersion": "1.0", "classification": "Restricted",
            "artifact": {"path": "module-coverage.xlsx", "sizeBytes": workbook.stat().st_size,
                         "sha256": digest},
        }, "Workbook manifest must independently bind size, digest and classification")
        require((xlsx_directory / "checksums.sha256").read_text(encoding="ascii") ==
                f"{digest}  module-coverage.xlsx\n", "Workbook checksum text must agree")
        require(sorted(path.name for path in restricted_path.iterdir()) == original_names,
                "Export must not change the source report bundle")
        with zipfile.ZipFile(workbook) as content:
            require("[Content_Types].xml" in content.namelist() and "xl/workbook.xml" in content.namelist(),
                    "Excel export must be an OOXML workbook")
            raw_xml = b"".join(content.read(name) for name in content.namelist() if name.endswith(".xml"))
        require(b"Restricted" in raw_xml and all(marker.encode() not in raw_xml for marker in hidden),
                "Workbook includes classification but not private source evidence")

        xlsx_failed = review("--report", tampered, "--format", "coverage-xlsx", "--output", xlsx_parent)
        require(xlsx_failed.returncode == 4 and not xlsx_failed.stdout and
                json.loads(xlsx_failed.stderr) == {"code": "ArtifactHashMismatch"} and
                sorted(xlsx_parent.iterdir()) == [xlsx_directory],
                "Invalid source must not publish files or return workbook output")
        require(review("--report", good, "--format", "coverage-xlsx").returncode == 2 and
                review("--report", good, "--output", xlsx_parent).returncode == 2 and
                review("--report", good, "--format", "coverage-ndjson", "--output", xlsx_parent).returncode == 2,
                "XLSX alone requires a separate explicit output directory")

        detailed_parent = root / "xlsx-hardware-output"
        detailed_parent.mkdir()
        no_evidence = review("--report", good, "--format", "coverage-hardware-xlsx",
                             "--output", detailed_parent)
        require(no_evidence.returncode == 4 and not no_evidence.stdout and
                json.loads(no_evidence.stderr) == {"code": "NoEligibleHardwareEvidence"} and
                not list(detailed_parent.iterdir()), "Hardware export needs eligible evidence")
        detailed = review("--report", restricted_path, "--format", "coverage-hardware-xlsx",
                          "--output", detailed_parent)
        require(detailed.returncode == 0 and not detailed.stderr, "Eligible hardware workbook must export")
        detailed_result = json.loads(detailed.stdout)
        require(detailed_result["classification"] == "Restricted",
                "Enabling the sheet must not lower bundle classification")
        detailed_file = Path(detailed_result["output"]) / "module-coverage.xlsx"
        with zipfile.ZipFile(detailed_file) as book:
            sheet = book.read("xl/worksheets/sheet3.xml")
            require(b"OS-usable physical memory" in sheet and b"8765432100" in sheet and
                    b"Available physical memory" in sheet and b"876543210" in sheet and
                    volume_id.encode() not in sheet and b"GlobalMemoryStatusEx" not in sheet,
                    "Hardware sheet emits only allowlisted static memory labels and exact byte counts")
        with zipfile.ZipFile(workbook) as aggregate_book:
            require("xl/worksheets/sheet3.xml" not in aggregate_book.namelist(),
                    "Default coverage-xlsx workbook must remain aggregate only")

        # Independently author summary JSON and parse the workbook's typed cells without using
        # product helper code. These fabricated numbers exercise serialization, not machine plausibility.
        large_integer = deepcopy(restricted)
        memory = next(run for run in large_integer["runs"] if run["collector"]["id"] == "03")
        readings = {"usablePhysical": 18_446_744_073_709_551_615, "availablePhysical": 999_999_999_999_999}
        for observation in memory["result"]["observations"]:
            if observation["field"] in readings:
                observation["value"] = readings[observation["field"]]
        large_path = root / "synthetic-lossless-integer"
        write_bundle(large_path, large_integer, json.dumps(large_integer).encode("utf-8"))
        large_result = review("--report", large_path, "--format", "coverage-hardware-xlsx",
                              "--output", detailed_parent)
        require(large_result.returncode == 0 and not large_result.stderr,
                "The detailed workbook should accept both exact synthetic integer readings")
        large_workbook = Path(json.loads(large_result.stdout)["output"]) / "module-coverage.xlsx"
        ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
        with zipfile.ZipFile(large_workbook) as container:
            worksheet = ET.fromstring(container.read("xl/worksheets/sheet3.xml"))
        cells = {cell.attrib["r"]: cell for cell in worksheet.findall(".//m:c", ns)}
        require(cells["A2"].findtext("m:is/m:t", namespaces=ns) == "OS-usable physical memory" and
                cells["B2"].attrib.get("t") == "inlineStr" and
                cells["B2"].findtext("m:is/m:t", namespaces=ns) == str(readings["usablePhysical"]) and
                cells["B2"].find("m:v", ns) is None and cells["B2"].find("m:f", ns) is None,
                "The oversized exact integer should be inline text, not a rounded number or formula")
        require(cells["A3"].findtext("m:is/m:t", namespaces=ns) == "Available physical memory" and
                cells["B3"].attrib.get("t") == "n" and
                cells["B3"].findtext("m:v", namespaces=ns) == str(readings["availablePhysical"]),
                "The exact 15-digit boundary should remain a numeric cell")

        # Parse every XML part, including properties and package relationships, so a private
        # marker cannot hide outside the visible worksheet or behind XML character escaping.
        sensitive_fixture = deepcopy(restricted)
        module = next(run for run in sensitive_fixture["runs"] if run["collector"]["id"] == "03")
        raw_fields = {
            "entity": "fixture raw device <> ه",
            "field": "fixture private column > &",
            "value": "=RAW_TEST_EXPRESSION(Ω)",
            "source": "fixture-source <opaque>",
        }
        module["result"]["observations"].append({
            **raw_fields, "observedAtUtc": fixture_timestamp, "valueStatus": "Present",
            "evidenceType": "Observed", "confidence": "High", "classification": "Restricted",
        })
        sensitive_path = root / "synthetic-omitted-workbook-labels"
        write_bundle(sensitive_path, sensitive_fixture, json.dumps(sensitive_fixture).encode("utf-8"))
        clean_parent = root / "independent-workbook-parts"
        clean_parent.mkdir()
        for export_format in ("coverage-xlsx", "coverage-hardware-xlsx"):
            projection = review("--report", sensitive_path, "--format", export_format,
                                "--output", clean_parent)
            require(projection.returncode == 0 and not projection.stderr,
                    "Permitted workbook content must remain exportable with an excluded restricted observation")
            metadata = json.loads(projection.stdout)
            require(metadata["classification"] == "Restricted", "Excluding raw labels must not downgrade classification")
            projected_book = Path(metadata["output"]) / "module-coverage.xlsx"
            with zipfile.ZipFile(projected_book) as container:
                emitted_parts = container.namelist()
                require(emitted_parts and all(name.endswith((".xml", ".rels")) for name in emitted_parts),
                        "The exported workbook must not carry hidden binaries or unexpected payloads")
                for name in emitted_parts:
                    require(all(marker not in name for marker in raw_fields.values()),
                            "Synthetic raw markers must not appear in package part names")
                    tree = ET.fromstring(container.read(name))
                    decoded_content = "".join(tree.itertext()) + " ".join(
                        value for node in tree.iter() for value in node.attrib.values())
                    require(all(marker not in decoded_content for marker in raw_fields.values()),
                            "Synthetic raw markers must not appear in any XML part or attribute")
                    require(not any(node.tag.rsplit("}", 1)[-1] == "f" for node in tree.iter()),
                            "No formula cells should be emitted from private text or other evidence")

        typed_scope = deepcopy(restricted)
        scoped_module = next(run for run in typed_scope["runs"] if run["collector"]["id"] == "03")
        numeric_sentinel = 6_527_190_483
        detailed_count = 8_765_432_100
        for observation in scoped_module["result"]["observations"]:
            if observation["field"] == "availablePhysical":
                observation["classification"] = "Restricted"
                observation["value"] = numeric_sentinel
        typed_path = root / "synthetic-typed-observation-policy"
        write_bundle(typed_path, typed_scope, json.dumps(typed_scope).encode("utf-8"))
        typed_export = review("--report", typed_path, "--format", "coverage-hardware-xlsx",
                              "--output", clean_parent)
        require(typed_export.returncode == 0 and not typed_export.stderr,
                "A denied detail row must not discard a sibling measurement that is in scope")
        typed_metadata = json.loads(typed_export.stdout)
        require(typed_metadata["classification"] == "Restricted",
                "Omitting a Restricted typed value does not lower classification")
        typed_workbook = Path(typed_metadata["output"]) / "module-coverage.xlsx"
        with zipfile.ZipFile(typed_workbook) as container:
            worksheet = ET.fromstring(container.read("xl/worksheets/sheet3.xml"))
            parts = [container.read(name) for name in container.namelist()]
        rows = worksheet.findall(".//m:sheetData/m:row", ns)
        require(len(rows) == 2 and rows[1].findtext("m:c[@r='A2']/m:is/m:t", namespaces=ns) ==
                "OS-usable physical memory" and rows[1].findtext("m:c[@r='B2']/m:v", namespaces=ns) ==
                str(detailed_count), "Only the permitted exact count remains in the opt-in sheet")
        require(all(str(numeric_sentinel).encode("ascii") not in part for part in parts),
                "A restricted numeric observation must not appear anywhere in the workbook package")

        # Verify the same coverage values in both workbook modes using an independent XML reader.
        typing_fixture = deepcopy(capacity)
        typing_runs = {run["collector"]["id"]: run for run in typing_fixture["runs"]}
        typing_fixture["runs"] = [typing_runs["04"], typing_runs["03"]]
        typing_runs["04"]["result"] = {
            "status": "Skipped", "coverage": "Synthetic not-collected module",
            "observations": [], "errorCode": None,
        }
        memory_rows = {row["field"]: row for row in typing_runs["03"]["result"]["observations"]}
        memory_rows["availablePhysical"]["value"] = 0
        memory_rows["usablePhysical"].update(value=None, valueStatus="NotCollected")
        # No installedPhysical observation was supplied.
        typing_path = root / "synthetic-workbook-zero-and-omissions"
        write_bundle(typing_path, typing_fixture, json.dumps(typing_fixture).encode("utf-8"))
        overview_counts = {
            "Module count": 2, "Success": 1, "Partial": 0, "Skipped": 1,
            "NotSupported": 0, "AccessDenied": 0, "Failed": 0, "Cancelled": 0,
        }

        def workbook_rows(container, sheet_number):
            sheet = ET.fromstring(container.read(f"xl/worksheets/sheet{sheet_number}.xml"))
            return sheet.findall("m:sheetData/m:row", ns)

        def typed_cell(cell):
            if cell.attrib.get("t") == "n" and cell.find("m:f", ns) is None:
                return int(cell.findtext("m:v", namespaces=ns))
            require(cell.attrib.get("t") == "inlineStr" and cell.find("m:f", ns) is None,
                    "Expected a numeric cell or literal inline text")
            return cell.findtext("m:is/m:t", namespaces=ns)

        for export_format in ("coverage-xlsx", "coverage-hardware-xlsx"):
            projection = review("--report", typing_path, "--format", export_format,
                                "--output", clean_parent)
            require(projection.returncode == 0 and not projection.stderr,
                    f"{export_format} must export the synthetic typing fixture")
            directory = Path(json.loads(projection.stdout)["output"])
            with zipfile.ZipFile(directory / "module-coverage.xlsx") as container:
                overview = [tuple(map(typed_cell, row)) for row in workbook_rows(container, 1)]
                require(overview == [("Classification", "Internal"), *overview_counts.items()],
                        "Overview counters, including genuine zeros, must be numeric in either workbook")
                modules = [tuple(map(typed_cell, row)) for row in workbook_rows(container, 2)]
                require(modules == [("Module", "Status"), ("03", "Success"), ("04", "Skipped")],
                        "Missing modules must stay absent and explicitly skipped modules must remain text")
                if export_format == "coverage-hardware-xlsx":
                    measurements = [tuple(map(typed_cell, row)) for row in workbook_rows(container, 3)]
                    require(measurements == [("Measurement", "Bytes"), ("Available physical memory", 0)],
                            "An observed zero stays numeric; missing and NotCollected values have no rows")

        def validate_workbook(directory):
            return subprocess.run([dotnet, str(emi), "validate-workbook", "--export", str(directory)],
                                  capture_output=True, text=True, timeout=30, check=False)

        checked = validate_workbook(xlsx_directory)
        require(checked.returncode == 0 and not checked.stderr and json.loads(checked.stdout) ==
                {"valid": True, "code": "Valid", "classification": "Restricted"},
                "Intact workbook export must verify with matching classification")
        # Mutate only metadata from a real synthetic CLI export. Hash and workbook stay intact.
        export_manifest = xlsx_directory / "manifest.json"
        original_manifest = export_manifest.read_bytes()
        manifest_document = json.loads(original_manifest)
        canonical_manifest = json.dumps(manifest_document, separators=(",", ":"))
        root_marker = '"artifact":{'
        require(canonical_manifest.count(root_marker) == 1, "Workbook fixture has one artifact object")
        malformed_cases = [
            ('{"classification":"Restricted",' + canonical_manifest[1:], "InvalidManifest"),
            ('{"ExtraMetadata":0,' + canonical_manifest[1:], "InvalidManifest"),
            (canonical_manifest.replace(root_marker, root_marker + '"path":"module-coverage.xlsx",', 1),
             "InvalidArtifactMetadata"),
            (canonical_manifest.replace(root_marker, root_marker + '"ExtraMetadata":0,', 1),
             "InvalidArtifactMetadata"),
        ]
        try:
            for mutated_text, code in malformed_cases:
                export_manifest.write_bytes(mutated_text.encode("ascii"))
                rejected = validate_workbook(xlsx_directory)
                require(rejected.returncode == 4 and not rejected.stderr and json.loads(rejected.stdout) ==
                        {"valid": False, "code": code, "classification": None},
                        "Duplicate and extra manifest properties must fail closed even with intact workbook bytes")
        finally:
            export_manifest.write_bytes(original_manifest)
        require(validate_workbook(xlsx_directory).returncode == 0,
                "Restoring unmodified export metadata should restore successful verification")

        checksum_path = xlsx_directory / "checksums.sha256"
        original_checksum = checksum_path.read_bytes()
        manifest_at_limit = original_manifest.ljust(4096, b" ")
        try:
            export_manifest.write_bytes(manifest_at_limit)
            require(validate_workbook(xlsx_directory).returncode == 0,
                    "An otherwise valid manifest at exactly 4096 bytes is allowed")
            export_manifest.write_bytes(manifest_at_limit + b" ")
            oversized_manifest = validate_workbook(xlsx_directory)
            require(oversized_manifest.returncode == 4 and not oversized_manifest.stderr and
                    json.loads(oversized_manifest.stdout) ==
                    {"valid": False, "code": "WorkbookExportReadFailed", "classification": None},
                    "A 4097-byte manifest is rejected before trusting its JSON or classification")
            export_manifest.write_bytes(original_manifest)
            checksum_cases = (
                (None, "WorkbookExportReadFailed"),
                (b"", "WorkbookExportReadFailed"),
                (b" " * 257, "WorkbookExportReadFailed"),
                (original_checksum.ljust(256, b" "), "ChecksumListMismatch"),
                (bytes([ord("1") if original_checksum[0] == ord("0") else ord("0")]) +
                 original_checksum[1:], "ChecksumListMismatch"),
            )
            for payload, code in checksum_cases:
                if payload is None:
                    checksum_path.unlink()
                else:
                    checksum_path.write_bytes(payload)
                malformed = validate_workbook(xlsx_directory)
                require(malformed.returncode == 4 and not malformed.stderr and
                        json.loads(malformed.stdout) == {"valid": False, "code": code, "classification": None},
                        "Missing, oversized or noncanonical checksums fail closed without classification")
        finally:
            export_manifest.write_bytes(original_manifest)
            checksum_path.write_bytes(original_checksum)
        require(validate_workbook(xlsx_directory).returncode == 0,
                "Restored sidecars verify with the unchanged workbook")

        original_workbook = workbook.read_bytes()
        modified_workbook = bytearray(original_workbook)
        modified_workbook[-1] ^= 1
        workbook.write_bytes(modified_workbook)
        altered = validate_workbook(xlsx_directory)
        require(altered.returncode == 4 and not altered.stderr and json.loads(altered.stdout) ==
                {"valid": False, "code": "ArtifactHashMismatch", "classification": None},
                "Same-size workbook tampering must fail closed with no classification claim")
        original_as_workbook = validate_workbook(restricted_path)
        require(original_as_workbook.returncode == 4 and
                json.loads(original_as_workbook.stdout)["code"] == "WorkbookExportReadFailed",
                "Legacy HTML/JSON source directory is not a workbook export")
        workbook.write_bytes(original_workbook)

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
    print("Review fixture smoke passed: aggregate JSON, minimal CSV/text/NDJSON/XLSX, capacity assessment, classification, validated rejection, tamper and invalid arguments.")


if __name__ == "__main__":
    main()

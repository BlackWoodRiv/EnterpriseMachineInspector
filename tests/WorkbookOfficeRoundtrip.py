"""Optional synthetic round trip through LibreOffice and an independent OOXML reader.

Requires LibreOffice (soffice) and openpyxl. This checks only the generated fixture,
not desktop Microsoft Excel, a user's workbook, or an edited EMI export manifest.
"""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from ReviewFixtureSmoke import require, write_bundle


def run_smoke(dotnet, emi, summary_bytes, office):
    from openpyxl import load_workbook

    summary = json.loads(summary_bytes)
    runs = {run["collector"]["id"]: run for run in summary["runs"]}
    summary["runs"] = [runs["03"], runs["04"]]
    summary["status"] = "Partial"
    timestamp = summary["completedAtUtc"]

    def memory(field, source, value, status="Present"):
        return {
            "entity": "memory", "field": field, "source": source, "value": value,
            "observedAtUtc": timestamp, "unit": "bytes", "valueStatus": status,
            "evidenceType": "Observed", "confidence": "High", "classification": "Internal",
        }

    exact_text = str(18_446_744_073_709_551_615)
    runs["03"]["result"] = {
        "status": "Success", "coverage": "Synthetic memory typing",
        "errorCode": None, "observations": [
            memory("installedPhysical", "GetPhysicallyInstalledSystemMemory", int(exact_text)),
            memory("usablePhysical", "GlobalMemoryStatusEx", None, "NotCollected"),
            memory("availablePhysical", "GlobalMemoryStatusEx", 0),
        ],
    }
    runs["04"]["result"] = {
        "status": "Skipped", "coverage": "Synthetic skipped module",
        "errorCode": None, "observations": [],
    }

    def check_cells(workbook_file):
        book = load_workbook(workbook_file, read_only=True, keep_links=False)
        try:
            require(book.sheetnames == ["Overview", "Modules", "Hardware"], "Expected three fixture sheets")
            require(tuple(book["Modules"].values) == (("Module", "Status"), ("03", "Success"), ("04", "Skipped")),
                    "Padded module IDs and explicit status text must round-trip")
            require(tuple(book["Hardware"].values) == (("Measurement", "Bytes"),
                    ("Installed physical memory", exact_text), ("Available physical memory", 0)),
                    "Exact large text and numeric zero must round-trip; unavailable memory stays omitted")
            require(book["Hardware"]["B2"].data_type == "s" and book["Hardware"]["B3"].data_type == "n",
                    "Workbook cell types must stay distinct")
            require(book["Overview"]["B4"].value == 0 and book["Overview"]["B4"].data_type == "n",
                    "Zero Overview counters must stay numeric")
        finally:
            book.close()

    with tempfile.TemporaryDirectory(prefix="emi-office-fixture-") as raw_root:
        root = Path(raw_root).resolve()
        bundle, out, roundtrip = root / "synthetic-bundle", root / "exports", root / "roundtrip"
        out.mkdir()
        roundtrip.mkdir()
        write_bundle(bundle, summary, json.dumps(summary).encode("utf-8"))
        report = subprocess.run([dotnet, str(emi), "review", "--report", str(bundle),
                                 "--format", "coverage-hardware-xlsx", "--output", str(out)],
                                check=True, capture_output=True, text=True, timeout=30)
        original = Path(json.loads(report.stdout)["output"]) / "module-coverage.xlsx"
        before = original.read_bytes()
        check_cells(original)
        subprocess.run([office, "-env:UserInstallation=" + (root / "office-profile").as_uri(),
                        "--headless", "--convert-to", "xlsx:Calc MS Excel 2007 XML",
                        "--outdir", str(roundtrip), str(original)],
                       check=True, capture_output=True, text=True, timeout=45)
        converted = roundtrip / original.name
        require(converted.is_file(), "LibreOffice did not produce the round-tripped fixture")
        check_cells(converted)
        require(original.read_bytes() == before, "The original EMI workbook must be unchanged")
    print("LibreOffice synthetic workbook round-trip passed: module IDs, numeric zero and exact integer-as-text.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--office", default="soffice")
    parser.add_argument("--emi", type=Path, required=True, help="Release EMI console DLL")
    parser.add_argument("--summary", type=Path, required=True, help="EMI.Tests --emit-summary synthetic fixture only")
    args = parser.parse_args()
    run_smoke(args.dotnet, args.emi.resolve(), args.summary.read_bytes(), args.office)

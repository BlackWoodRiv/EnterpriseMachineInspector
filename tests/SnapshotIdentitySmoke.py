"""Checks identical stable observations through the portable comparison CLI."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import tempfile
from uuid import uuid4

from ReviewFixtureSmoke import require, write_bundle


def run_smoke(dotnet, emi, summary_bytes):
    baseline = json.loads(summary_bytes)
    os_run = next(run for run in baseline["runs"] if run["collector"]["id"] == "02")
    baseline["runs"] = [os_run]
    baseline["status"] = "Success"
    timestamp = baseline["completedAtUtc"]

    def observation(field, value):
        return {"entity": "os", "field": field, "value": value, "source": "Synthetic fixture",
                "observedAtUtc": timestamp, "valueStatus": "Present", "evidenceType": "Observed",
                "confidence": "High", "classification": "Internal"}

    os_run["result"] = {
        "status": "Success", "coverage": "Synthetic identical stable evidence", "errorCode": None,
        "observations": [observation("version", "10.0.26100"), observation("architecture", "X64")],
    }
    candidate = deepcopy(baseline)
    candidate["scanId"] = str(uuid4())
    candidate["runs"][0]["runId"] = str(uuid4())

    with tempfile.TemporaryDirectory(prefix="emi-identical-comparison-") as raw_root:
        root = Path(raw_root)
        previous, current = root / "baseline", root / "current"
        write_bundle(previous, baseline, json.dumps(baseline).encode("utf-8"))
        write_bundle(current, candidate, json.dumps(candidate).encode("utf-8"))
        full = subprocess.run([dotnet, str(emi), "compare", "--baseline", str(previous), "--current",
                               str(current), "--confirm-same-machine"], check=True, capture_output=True,
                              text=True, timeout=30)
        summary = subprocess.run([dotnet, str(emi), "compare", "--baseline", str(previous), "--current",
                                  str(current), "--confirm-same-machine", "--summary-only"], check=True,
                                 capture_output=True, text=True, timeout=30)
        changes = json.loads(full.stdout)["changes"]
        require(changes["baselineScanId"] == baseline["scanId"] and changes["currentScanId"] == candidate["scanId"],
                "Identical evidence must not collapse distinct verified scan identities")
        require({(row["key"]["field"], row["change"]) for row in changes["fields"]} ==
                {("architecture", "Unchanged"), ("version", "Unchanged")},
                "Stable evidence must not fabricate a change")
        require(json.loads(summary.stdout) == {
            "code": "Eligible", "classification": "Internal", "failedInput": None, "summary": {
                "compatibility": "Eligible", "added": 0, "removed": 0, "modified": 0,
                "unchanged": 2, "unknown": 0, "ambiguous": 0, "hasComparableFields": True,
                "hasConfirmedChanges": False, "hasUncertainFields": False,
            },
        }, "Public aggregate shape and unchanged-only semantics must remain exact")
    print("Identical synthetic snapshots retained two stable unchanged fields and exact public summary.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--emi", type=Path, required=True, help="Release EMI console DLL")
    parser.add_argument("--summary", type=Path, required=True, help="EMI.Tests --emit-summary synthetic fixture only")
    args = parser.parse_args()
    run_smoke(args.dotnet, args.emi.resolve(), args.summary.read_bytes())

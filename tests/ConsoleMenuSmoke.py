"""Exercise the actual console entry point with and without a terminal on Linux."""
import hashlib
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import time
import uuid


def test_menu(command):
    master, terminal = pty.openpty()
    application = subprocess.Popen(command, stdin=terminal, stdout=terminal, stderr=terminal)
    os.close(terminal)
    captured = bytearray()

    def expect(prompt):
        marker = prompt.encode()
        deadline = time.monotonic() + 10
        while marker not in captured:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
                raise AssertionError(f"Missing prompt {prompt!r} in {captured.decode(errors='replace')!r}")
            captured.extend(os.read(master, 8192))
        del captured[:captured.index(marker) + len(marker)]

    def enter(value):
        os.write(master, (value + "\n").encode())

    try:
        expect("Select an option:")
        enter("3")
        expect("Profile (Enter for quick):")
        enter("network")
        expect("06  Network infrastructure")
        expect("Select an option:")
        enter("1")
        expect("Profile (Enter for quick):")
        enter("")
        expect("Start this local read-only scan?")
        enter("n")
        expect("Select an option:")
        enter("2")
        expect("Module IDs, separated")
        enter("99")
        expect("Enter module IDs from the list.")
        expect("Select an option:")
        enter("6")
        expect("Report directory (blank to cancel):")
        enter("")
        expect("Select an option:")
        enter("0")
        assert application.wait(timeout=10) == 0
    finally:
        if application.poll() is None:
            application.kill()
            application.wait()
        os.close(master)


def write_bundle(directory, version, machine_id="fixture-machine"):
    directory.mkdir()
    timestamp = "2026-12-09T00:00:00Z"
    scan_id = str(uuid.uuid4())
    summary = {
        "schemaVersion": "0.1.0", "toolVersion": "0.1.0", "scanId": scan_id,
        "machineId": machine_id, "profile": "custom", "startedAtUtc": timestamp,
        "completedAtUtc": timestamp, "status": "Success",
        "runs": [{
            "runId": str(uuid.uuid4()), "collector": {"id": "02", "name": "Operating system"},
            "startedAtUtc": timestamp, "completedAtUtc": timestamp, "durationMilliseconds": 0,
            "result": {"status": "Success", "coverage": "Fixture coverage", "observations": [{
                "entity": "os", "field": "version", "value": version,
                "source": "Fixture", "observedAtUtc": timestamp,
            }]},
        }],
    }
    artifacts = []
    for name, content in {"summary.json": json.dumps(summary).encode(), "index.html": b"<html></html>"}.items():
        (directory / name).write_bytes(content)
        artifacts.append({"path": name, "sizeBytes": len(content), "sha256": hashlib.sha256(content).hexdigest()})
    manifest = {key: summary[key] for key in ("schemaVersion", "scanId", "machineId", "profile")}
    manifest.update(classification="Internal", artifacts=artifacts)
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (directory / "checksums.sha256").write_text(
        "".join(f'{item["sha256"]}  {item["path"]}\n' for item in artifacts), encoding="utf-8", newline="\n")
    return scan_id


def test_compare(command):
    with tempfile.TemporaryDirectory(prefix="emi-cli-compare-") as root:
        baseline, current, other = (Path(root) / name for name in ("baseline", "current", "other"))
        baseline_id = write_bundle(baseline, "10.0.100")
        current_id = write_bundle(current, "10.0.200")
        write_bundle(other, "10.0.200", machine_id="other-fixture")

        def compare(path, *extra):
            return subprocess.run([*command, "compare", "--current", path, "--baseline", baseline, *extra],
                                  capture_output=True, text=True, timeout=10)

        assert compare(current).returncode == 2, "Same-machine confirmation is required"
        confirmed = "--confirm-same-machine"
        assert compare(current, confirmed, confirmed).returncode == 2, "Duplicate arguments are rejected"
        result = compare(current, confirmed)
        assert result.returncode == 0, result.stderr or result.stdout
        comparison = json.loads(result.stdout)
        assert comparison["code"] == "Eligible"
        changes = comparison["changes"]
        assert changes["baselineScanId"] == baseline_id and changes["currentScanId"] == current_id
        assert changes["classification"] == "Internal"
        assert changes["fields"] == [{
            "key": {"moduleId": "02", "entity": "os", "field": "version"}, "change": "Modified",
        }]
        assert "10.0.100" not in result.stdout and "10.0.200" not in result.stdout

        result = compare(other, confirmed)
        assert result.returncode == 4 and json.loads(result.stdout)["code"] == "MachineIdMismatch"
        (current / "summary.json").write_text("tampered", encoding="utf-8")
        result = compare(current, confirmed)
        assert result.returncode == 4 and json.loads(result.stdout)["failedInput"] == "Current"


def main():
    command = sys.argv[1:]
    if not command:
        raise SystemExit("Pass the dotnet executable and built emi.dll.")

    test_menu(command)
    test_compare(command)
    redirected = subprocess.run(command, input="", capture_output=True, text=True, timeout=10)
    assert redirected.returncode == 0 and "emi menu" in redirected.stdout and "Select an option:" not in redirected.stdout
    forced = subprocess.run([*command, "menu"], input="", capture_output=True, text=True, timeout=10)
    assert forced.returncode == 2 and "requires an interactive console" in forced.stderr
    plan = subprocess.check_output([*command, "plan", "--profile", "network"], text=True, timeout=10)
    assert [entry["id"] for entry in json.loads(plan)] == ["06", "07", "10", "24", "27"]

    print("Interactive menu, input validation, redirected CLI behavior, and snapshot comparison passed.")


if __name__ == "__main__":
    main()

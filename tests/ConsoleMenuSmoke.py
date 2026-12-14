"""Exercise the actual console entry point with and without a terminal on Linux."""
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import subprocess
import sys
import tempfile
import time
import uuid


def test_menu(command, *, progress_eof=False):
    master, terminal = pty.openpty()
    application = subprocess.Popen(command, stdin=terminal, stdout=terminal, stderr=terminal,
                                   env={**os.environ, "NO_COLOR": "1"})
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
        end = captured.index(marker) + len(marker)
        segment = bytes(captured[:end]).decode(errors="replace")
        del captured[:end]
        return segment

    def enter(value):
        os.write(master, (value + "\n").encode())

    try:
        home = expect("Select an option:")
        assert "EMI | Enterprise Machine Inspector" in home and "4. Module delivery progress" in home
        assert "\r\nScan\r\n" in home and "\r\nTools\r\n" in home
        assert "1. Quick / Full scan" in home and "7. Files & folders" not in home and "8. Check selected text files" not in home and "0. Exit" in home
        assert max(map(len, home.splitlines())) <= 56 and "\x1b[" not in home
        if progress_eof:
            enter("4")
            expect("Module ID for evidence (blank to go back):")
            # In the canonical Linux PTY, Ctrl+D at an empty input line supplies EOF.
            os.write(master, b"\x04")
            assert application.wait(timeout=10) == 0, "EOF in progress view should exit without hanging"
            return

        enter("3")
        assert "\x1b[" not in expect("Profile number (Enter for quick, 0 to cancel):")
        enter("9")
        expect("06  Network infrastructure")
        expect("Select an option:")
        for retired in ("7", "8"):
            enter(retired)
            expect("Choose a numbered option.")
            expect("Select an option:")
        enter("1")
        expect("Profile number")
        enter("2")
        expect("20,000 entries and 12 levels per root")
        expect("Data drive or folder (blank to finish):")
        enter(r"D:\FixtureData")
        expect("Data drive or folder (blank to finish):")
        enter("")
        expect("Allow a bounded folder picker within the selected roots?")
        enter("y")
        assert r"1. D:\FixtureData" in expect("Project folder under a selected root")
        enter("۱")
        expect(r"Project metadata scope: D:\FixtureData")
        preview = expect("Start this local read-only scan?")
        assert "Report location: " in preview and "EMI-<scan-id>" in preview
        assert "Existing output directory" not in preview and "Paste file paths" not in preview
        enter("n")
        expect("Select an option:")
        enter("1")
        full_prompt = expect("Profile number (Enter for quick, 0 to cancel):")
        assert "Full scan" in full_prompt and "all 40 catalog modules" in full_prompt
        assert "extra data scope requires consent" in full_prompt
        enter("2")
        expect("Full scan covers the catalog, not the entire disk")
        expect("Data drive or folder (blank to finish):")
        enter(r"D:\FullFixture")
        expect("Data drive or folder (blank to finish):")
        enter("")
        expect(r"Selected for metadata-only inspection: D:\FullFixture")
        expect("Allow a bounded folder picker within the selected roots?")
        enter("y")
        expect("Project folder under a selected root")
        for invalid in [r"D:\FullFixtureOther", "D:\\", r"D:\FullFixture\..\Other"]:
            enter(invalid)
            expect("Choose a project directory inside a selected root")
            expect("Project folder under a selected root")
        enter(r"D:\FullFixture\Project A")
        expect(r"Project metadata scope: D:\FullFixture\Project A")
        preview = expect("Start this local read-only scan?")
        assert "Report location: " in preview and "EMI-<scan-id>" in preview
        assert "Existing output directory" not in preview and "Paste file paths" not in preview
        enter("n")
        expect("Select an option:")
        enter("1")
        expect("Profile number")
        enter("2")
        expect("Data drive or folder (blank to finish):")
        enter(r"D:\NoPicker")
        expect("Data drive or folder (blank to finish):")
        enter("")
        expect("Allow a bounded folder picker within the selected roots?")
        enter("n")
        preview = expect("Start this local read-only scan?")
        assert "Project folder under a selected root" not in preview and "Project metadata scope:" not in preview
        enter("n")
        expect("Select an option:")
        enter("2")
        expect("Module IDs, separated")
        enter("99")
        expect("Enter module IDs from the list.")
        expect("Select an option:")
        enter("4")
        expect("Delivery = verified criteria / listed criteria; Windows validation is separate.")
        expect("ID  Module")
        overview = expect("Module ID for evidence (blank to go back):")
        assert "Execution context" in overview and "Windows Firewall" in overview, "Progress lists catalog modules"
        enter("2")
        expect("Enter a two-digit module ID from 01 to 40.")
        expect("Module ID for evidence (blank to go back):")
        enter("99")
        expect("Enter a two-digit module ID from 01 to 40.")
        expect("Module ID for evidence (blank to go back):")
        enter("19")
        expect("Opt-in data drive inspection: choose 1, then Full scan")
        expect("Module ID for evidence (blank to go back):")
        enter("01")
        detail = expect("Module ID for evidence (blank to go back):")
        header, verified_heading, criteria = detail.partition("Verified criteria")
        delivered, open_heading, pending = criteria.partition("Open criteria")
        assert verified_heading and open_heading, "Separate delivered and open criteria sections are required"
        for marker in ("Phase: P02", "Implementation state: Complete", "Windows validation: Windows partial"):
            assert marker in header, f"Progress detail missing {marker!r}"
        summary = re.search(r"Delivery: (\d+)% \((\d+)/(\d+) criteria\)", header)
        assert summary, "The progress summary must show a percentage and both criterion counts"
        percent, verified_count, total_count = map(int, summary.groups())
        verified_rows = [line for line in delivered.splitlines() if line.startswith("  - ")]
        open_rows = [line for line in pending.splitlines() if line.startswith("  - ")]
        assert len(verified_rows) == 6 and not open_rows and "(None listed.)" in pending
        assert verified_count == len(verified_rows) and total_count == len(verified_rows) + len(open_rows)
        assert percent == 100 * verified_count // total_count, "The delivery percentage must use the visible counts"
        for evidence in ("[WIN-01A]", "[WIN-01B]", "[MOD-G41]"):
            assert evidence in delivered and evidence not in pending
        assert "[WIN-01-ASINVOKER-02]" in delivered and "[WIN-01-ASINVOKER-02]" not in pending
        assert "Document and verify normal versus elevated and service-account execution" in delivered
        assert "[WIN-01-PRIVILEGE-01]" in delivered and "Show available and enabled privileges and output ACL context" in delivered
        enter("")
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


def write_bundle(directory, version, machine_id="fixture-machine", *,
                 schema_version="0.1.0", manifest_machine_id=None, timestamp="2026-12-09T00:00:00Z",
                 edit_summary=None, edit_manifest=None, edit_summary_bytes=None):
    directory.mkdir()
    scan_id = str(uuid.uuid4())
    summary = {
        "schemaVersion": schema_version, "toolVersion": "0.1.0", "scanId": scan_id,
        "machineId": machine_id, "profile": "custom", "startedAtUtc": timestamp,
        "completedAtUtc": timestamp, "status": "Success",
        "runs": [{
            "runId": str(uuid.uuid4()), "collector": {"id": "02", "name": "Operating system", "version": "0.1.0"},
            "startedAtUtc": timestamp, "completedAtUtc": timestamp, "durationMilliseconds": 0,
            "result": {"status": "Success", "coverage": "Fixture coverage", "observations": [{
                "entity": "os", "field": "version", "value": version,
                "source": "Fixture", "observedAtUtc": timestamp, "unit": None,
                "valueStatus": "Present", "evidenceType": "Observed", "confidence": "High",
                "classification": "Internal",
            }], "errorCode": None},
        }],
    }
    if edit_summary:
        edit_summary(summary)
    summary_bytes = json.dumps(summary).encode()
    if edit_summary_bytes:
        summary_bytes = edit_summary_bytes(summary_bytes)
    artifacts = []
    for name, content in {"summary.json": summary_bytes, "index.html": b"<html></html>"}.items():
        (directory / name).write_bytes(content)
        artifacts.append({"path": name, "sizeBytes": len(content), "sha256": hashlib.sha256(content).hexdigest()})
    manifest = {key: summary[key] for key in ("schemaVersion", "scanId", "machineId", "profile")}
    manifest.update(classification="Internal", artifacts=artifacts)
    if manifest_machine_id is not None:
        manifest["machineId"] = manifest_machine_id
    if edit_manifest:
        edit_manifest(manifest)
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

        def compare(path, *extra, reference=baseline):
            return subprocess.run([*command, "compare", "--current", path, "--baseline", reference, *extra],
                                  capture_output=True, text=True, timeout=10)

        def validate(path):
            result = subprocess.run([*command, "validate", "--report", path],
                                    capture_output=True, text=True, timeout=10)
            return result.returncode, json.loads(result.stdout)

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
        assert validate(current) == (0, {"valid": True, "code": "Valid"})

        incompatible = Path(root) / "unsupported-schema"
        write_bundle(incompatible, "10.0.200", schema_version="9.0.0")
        assert validate(incompatible) == (4, {"valid": False, "code": "UnsupportedSchema"})
        for checked_current, checked_baseline, side in ((incompatible, baseline, "Current"),
                                                       (current, incompatible, "Baseline")):
            result = compare(checked_current, confirmed, reference=checked_baseline)
            assert result.returncode == 4
            failure = json.loads(result.stdout)
            assert failure["code"] == "UnsupportedSchema" and failure["failedInput"] == side
            assert failure.get("changes") is None

        legacy_offset = Path(root) / "legacy-offset"
        target = Path(root) / "target-utc"
        write_bundle(legacy_offset, "10.0.200", timestamp="2026-12-09T05:30:00+05:30")
        write_bundle(target, "10.0.200", schema_version="0.1.1")
        artifacts_before = {file: file.read_bytes() for folder in (legacy_offset, target) for file in folder.iterdir()}
        for checked_current, checked_baseline in ((target, legacy_offset), (legacy_offset, target), (target, target)):
            result = compare(checked_current, confirmed, reference=checked_baseline)
            assert result.returncode == 0, result.stderr or result.stdout
            migrated = json.loads(result.stdout)
            assert migrated["code"] == "Eligible"
            assert migrated["changes"]["fields"] == [{
                "key": {"moduleId": "02", "entity": "os", "field": "version"}, "change": "Unchanged",
            }]
        assert all(file.read_bytes() == contents for file, contents in artifacts_before.items())
        assert {file for folder in (legacy_offset, target) for file in folder.iterdir()} == set(artifacts_before)

        for name, code, options in [
            ("target-offset", "InvalidSnapshotSummary",
             {"schema_version": "0.1.1", "timestamp": "2026-12-09T05:30:00+05:30"}),
            ("target-unknown-offset", "InvalidSnapshotSummary",
             {"schema_version": "0.1.1", "timestamp": "2026-12-09T00:00:00-00:00"}),
            ("legacy-excess-precision", "InvalidSnapshotSummary", {"timestamp": "2026-12-09T00:00:00.00000001Z"}),
            ("legacy-no-offset", "InvalidSnapshotSummary", {"timestamp": "2026-12-09T00:00:00"}),
            ("legacy-unknown-field", "InvalidSnapshotSummary", {"edit_summary": lambda summary:
             summary["runs"][0]["result"]["observations"][0].update(unknown=True)}),
            ("target-unknown-field", "InvalidSnapshotSummary",
             {"schema_version": "0.1.1", "edit_summary": lambda summary: summary.update(unknown=True)}),
            ("ambiguous-version", "InvalidSnapshotSummary", {"edit_summary_bytes": lambda payload:
             payload.replace(b'"schemaVersion": "0.1.0"', b'"schemaVersion": "0.1.0", "schemaVersion": "0.1.1"')}),
            ("unknown-manifest-field", "InvalidManifest", {"edit_manifest": lambda manifest: manifest.update(unknown=True)}),
            ("version-mismatch", "SnapshotIdentityMismatch",
             {"edit_manifest": lambda manifest: manifest.update(schemaVersion="0.1.1")}),
        ]:
            invalid = Path(root) / name
            write_bundle(invalid, "10.0.200", **options)
            for checked_current, checked_baseline, side in ((invalid, target, "Current"), (target, invalid, "Baseline")):
                result = compare(checked_current, confirmed, reference=checked_baseline)
                assert result.returncode == 4, (name, result.stderr or result.stdout)
                failure = json.loads(result.stdout)
                assert failure["code"] == code and failure["failedInput"] == side, (name, failure)
                assert failure.get("changes") is None

        inconsistent = Path(root) / "inconsistent-identity"
        write_bundle(inconsistent, "10.0.200", manifest_machine_id="other-fixture")
        assert validate(inconsistent) == (0, {"valid": True, "code": "Valid"})
        result = compare(inconsistent, confirmed)
        failure = json.loads(result.stdout)
        assert result.returncode == 4 and failure["code"] == "SnapshotIdentityMismatch"
        assert failure["failedInput"] == "Current" and failure.get("changes") is None

        summary = current / "summary.json"
        original = summary.read_bytes()
        modified = original.replace(b"10.0.200", b"10.0.201", 1)
        assert original != modified and len(original) == len(modified)
        summary.write_bytes(modified)
        assert validate(current) == (4, {"valid": False, "code": "ArtifactHashMismatch"})
        result = compare(current, confirmed)
        failure = json.loads(result.stdout)
        assert result.returncode == 4 and failure["code"] == "ArtifactHashMismatch"
        assert failure["failedInput"] == "Current" and failure.get("changes") is None

        summary.write_bytes(original)
        check_list = current / "checksums.sha256"
        check_list.write_bytes(check_list.read_bytes().replace(b"summary.json", b"summary.jsoN", 1))
        assert validate(current) == (4, {"valid": False, "code": "ChecksumListMismatch"})
        result = compare(current, confirmed)
        failure = json.loads(result.stdout)
        assert result.returncode == 4 and failure["code"] == "ChecksumListMismatch"
        assert failure["failedInput"] == "Current" and failure.get("changes") is None

        summary.write_text("tampered", encoding="utf-8")
        result = compare(current, confirmed)
        failure = json.loads(result.stdout)
        assert result.returncode == 4 and failure["code"] == "ArtifactSizeMismatch"
        assert failure["failedInput"] == "Current"


def test_colored_menu(command, *, term="xterm-256color"):
    master, terminal = pty.openpty()
    env = {**os.environ, "TERM": term}
    env.pop("NO_COLOR", None)
    application = subprocess.Popen(command, stdin=terminal, stdout=terminal, stderr=terminal, env=env)
    os.close(terminal)
    try:
        captured = bytearray()
        deadline = time.monotonic() + 10
        while b"Select an option:" not in captured:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([master], [], [], remaining)[0]
            captured.extend(os.read(master, 8192))
        styles = re.findall(rb"\x1b\[([0-9;]*)m", captured)
        if term == "dumb":
            assert not styles, "minimal terminals must remain plain"
        else:
            assert any(value in styles for value in (b"32", b"92")), "primary action should be green"
            assert any(value in styles for value in (b"36", b"96")), "title should be cyan"
            assert not any(value in styles for value in (b"33", b"93")), "yellow is reserved for cautions"
        plain = re.sub(rb"\x1b\[[0-9;]*m", b"", captured)
        assert b"1. Quick / Full scan" in plain and b"8. Check selected text files" not in plain
        os.write(master, b"0\n")
        assert application.wait(timeout=10) == 0
    finally:
        if application.poll() is None:
            application.kill()
            application.wait(timeout=10)
        os.close(master)

def main():
    command = sys.argv[1:]
    if not command:
        raise SystemExit("Pass the dotnet executable and built emi.dll.")

    test_menu(command)
    test_menu(command, progress_eof=True)
    test_colored_menu(command)
    test_colored_menu(command, term="dumb")
    test_compare(command)
    redirected = subprocess.run(command, input="", capture_output=True, text=True, timeout=10)
    assert redirected.returncode == 0 and "emi menu" in redirected.stdout and "Select an option:" not in redirected.stdout
    forced = subprocess.run([*command, "menu"], input="", capture_output=True, text=True, timeout=10)
    assert forced.returncode == 2 and "requires an interactive console" in forced.stderr
    plan = subprocess.check_output([*command, "plan", "--profile", "network"], text=True, timeout=10)
    assert [entry["id"] for entry in json.loads(plan)] == ["06", "07", "10", "24", "27"]

    os_plan = subprocess.run([*command, "scan", "--module", "02", "--confirm-os-identity",
                              "--os-servicing-channel", "ga", "--dry-run"], capture_output=True, text=True, timeout=10)
    assert os_plan.returncode == 0
    preview = json.loads(os_plan.stdout)
    assert preview["modules"][0]["id"] == "02" and preview["osIdentity"]["declaredServicingChannel"] == "GeneralAvailability"
    for arguments in (["scan", "--module", "02", "--os-servicing-channel", "ga"],
                      ["scan", "--module", "01", "--confirm-os-identity"],
                      ["scan", "--profile", "full", "--confirm-os-identity"],
                      ["scan", "--module", "02", "--confirm-os-identity", "--os-servicing-channel", "invalid"]):
        denied = subprocess.run([*command, *arguments, "--dry-run"], capture_output=True, text=True, timeout=10)
        assert denied.returncode == 2

    events = ["scan", "--module", "18", "--confirm-application-events"]
    for level in range(1, 6):
        result = subprocess.run([*command, *events, "--event-level", str(level), "--dry-run"],
                                capture_output=True, text=True, timeout=10)
        assert result.returncode == 0
        assert json.loads(result.stdout)["applicationEvents"] == {
            "channel": "Application", "level": level, "daysUtc": 30, "maxRecords": 10000, "payloads": False}
    for invalid in (events, [*events[:-1], "--event-level", "2"], [*events, "--event-level", "0"],
                    [*events, "--event-level", "6"], [*events, "--event-level", "2", "--event-level", "3"],
                    [*events, "--event-level", "2", "--module", "19"]):
        assert subprocess.run([*command, *invalid, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    packages = ["scan", "--module", "26", "--confirm-driver-packages"]
    preview = subprocess.run([*command, *packages, "--dry-run"], capture_output=True, text=True, timeout=10)
    assert preview.returncode == 0
    scope = json.loads(preview.stdout)["driverPackages"]
    assert scope["maximumRows"] == 1024 and scope["readOnly"] and not scope["binaryReads"]
    attached = subprocess.run([*command, *packages, "--present-devices", "--dry-run"],
                              capture_output=True, text=True, timeout=10)
    assert attached.returncode == 0
    device_scope = json.loads(attached.stdout)["driverPackages"]
    assert device_scope["presentDevices"] and not device_scope["localClassRegistry"]
    assert not device_scope["deviceIdentifiers"] and not scope["presentDevices"]
    identity = subprocess.run([*command, *packages, "--present-devices", "--include-device-identifiers", "--dry-run"],
                              capture_output=True, text=True, timeout=10)
    assert identity.returncode == 0
    assert json.loads(identity.stdout)["driverPackages"]["deviceIdentifiers"]
    assert not scope["signerMetadata"]
    signer = subprocess.run([*command, *packages, "--include-driver-signers", "--dry-run"],
                            capture_output=True, text=True, timeout=10)
    assert signer.returncode == 0
    signer_scope = json.loads(signer.stdout)["driverPackages"]
    assert signer_scope["signerMetadata"] and signer_scope["signerMaximumRows"] == 1024 and not signer_scope["binaryReads"]
    for invalid in (["scan", "--module", "26", "--present-devices"],
                    [*packages, "--include-device-identifiers"],
                    ["scan", "--module", "26", "--include-driver-signers"],
                    [*packages, "--include-driver-signers", "--include-driver-signers"],
                    [*packages, "--present-devices", "--include-device-identifiers", "--include-device-identifiers"],
                    [*packages, "--present-devices", "--present-devices"],
                    ["scan", "--module", "02", packages[-1]], ["scan", "--profile", "full", packages[-1]],
                    [*packages, packages[-1]]):
        assert subprocess.run([*command, *invalid, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    identity = ["scan", "--module", "19", "--identity-folder", r"D:\ProjectA",
                "--identity-file", r"D:\ProjectA\a.json", "--identity-file", r"D:\ProjectA\b.txt",
                "--confirm-file-identity", "--dry-run"]
    identity_plan = subprocess.run([*command, *identity], capture_output=True, text=True, timeout=10)
    assert identity_plan.returncode == 0
    identity_scope = json.loads(identity_plan.stdout)["fileIdentity"]
    assert identity_scope["exactFiles"] == 2 and identity_scope["sameFolder"] and identity_scope["readOnly"]
    assert not identity_scope["contentReads"] and not identity_scope["rawIdentifiers"]
    assert "ProjectA" not in identity_plan.stdout
    assert not identity_scope["hashComparison"] and not identity_scope["parserOutcome"]
    for flag, key in (("--confirm-file-hash", "hashComparison"), ("--confirm-file-parser", "parserOutcome")):
        preview = subprocess.run([*command, *identity, flag], capture_output=True, text=True, timeout=10)
        assert preview.returncode == 0
        scope = json.loads(preview.stdout)["fileIdentity"]
        assert scope[key] and scope["contentReads"] and not scope["rawDigests"]
        assert scope["maximumHashBytesPerPass"] == 102400
        for invalid in (["scan", "--module", "19", flag, "--dry-run"], [*identity, flag, flag]):
            assert subprocess.run([*command, *invalid], capture_output=True, timeout=10).returncode == 2
    for invalid in (
        [item for item in identity if item != "--confirm-file-identity"],
        [r"D:\ProjectA\a.json" if item == r"D:\ProjectA\b.txt" else item for item in identity],
        [r"D:\ProjectB\b.txt" if item == r"D:\ProjectA\b.txt" else item for item in identity],
        [r"D:\ProjectA\sub\b.txt" if item == r"D:\ProjectA\b.txt" else item for item in identity],
        [*identity, "--data-root", r"D:\ProjectA", "--confirm-data-metadata"]):
        assert subprocess.run([*command, *invalid], capture_output=True, timeout=10).returncode == 2

    log_source = ["scan", "--module", "16", "--log-source-folder", r"D:\EMI-Synthetic",
                  "--log-source-file", "synthetic.log", "--log-source-kind", "rolled",
                  "--confirm-log-source-metadata"]
    preview = subprocess.run([*command, *log_source, "--dry-run"], capture_output=True, text=True, timeout=10)
    assert preview.returncode == 0
    scope = json.loads(preview.stdout)["logSourceMetadata"]
    assert scope["exactFiles"] == 1 and scope["category"] == "Rolled" and scope["localOnly"] and scope["readOnly"]
    assert not scope["contentReads"] and not scope["directoryDiscovery"] and not scope["rawPaths"]
    assert "EMI-Synthetic" not in preview.stdout and "synthetic.log" not in preview.stdout
    for invalid in (
        [item for item in log_source if item != "--confirm-log-source-metadata"],
        ["02" if item == "16" else item for item in log_source],
        [r"..\outside.log" if item == "synthetic.log" else item for item in log_source],
        ["unknown" if item == "rolled" else item for item in log_source],
        [*log_source, "--confirm-log-source-metadata"],
    ):
        assert subprocess.run([*command, *invalid, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    config_preview = subprocess.run([*command, *log_source, "--log-config-stdin", "json", "--dry-run"],
                                    input="{}", capture_output=True, text=True, timeout=10)
    assert config_preview.returncode == 0
    assert json.loads(config_preview.stdout)["logSourceMetadata"]["suppliedConfiguration"] == "Json"
    for extra in (["--log-config-stdin", "unknown"], ["--log-config-stdin", "xml", "--log-config-stdin", "xml"]):
        assert subprocess.run([*command, *log_source, *extra, "--dry-run"], input="{}", capture_output=True,
                              text=True, timeout=10).returncode == 2

    discovery = ["scan", "--module", "16", "--log-source-folder", r"D:\EMI-Synthetic",
                 "--log-source-kind", "framework", "--discover-log-sources", "--confirm-log-source-metadata"]
    preview = subprocess.run([*command, *discovery, "--dry-run"], capture_output=True, text=True, timeout=10)
    assert preview.returncode == 0
    scope = json.loads(preview.stdout)["logSourceMetadata"]
    assert scope["directoryDiscovery"] and scope["maximumEntries"] == 256 and scope["exactFiles"] == 0
    assert not scope["recursive"] and not scope["contentReads"] and "EMI-Synthetic" not in preview.stdout
    joined = subprocess.run([*command, *discovery, "--log-config-stdin", "xml", "--dry-run"],
                            input="not-read", capture_output=True, text=True, timeout=10)
    assert joined.returncode == 0, joined.stderr
    scope = json.loads(joined.stdout)["logSourceMetadata"]
    assert scope["compareObservedDirectFiles"] and scope["suppliedConfiguration"] == "Xml"
    assert not scope["contentReads"] and not scope["recursive"]
    for invalid in (
        [*discovery, "--log-source-file", "synthetic.log"],
        [item for item in discovery if item != "--confirm-log-source-metadata"],
        [r"D:\\" if item == r"D:\EMI-Synthetic" else item for item in discovery],
        [*discovery, "--discover-log-sources"],
    ):
        assert subprocess.run([*command, *invalid, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    docker = ["scan", "--module", "29", "--confirm-local-docker"]
    docker_plan = subprocess.run([*command, *docker, "--dry-run"], capture_output=True, text=True, timeout=10)
    assert docker_plan.returncode == 0
    docker_scope = json.loads(docker_plan.stdout)["localDocker"]
    assert docker_scope["localOnly"] and docker_scope["readOnly"] and docker_scope["maximumRows"] == 256
    assert docker_scope["maximumStats"] == 16 and not docker_scope["inspect"] and not docker_scope["workloadActions"]
    docker_combined = subprocess.run([*command, *docker, "--docker-config-evidence-stdin", "--dry-run"],
                                     input="not-read", capture_output=True, text=True, timeout=10)
    assert docker_combined.returncode == 0, docker_combined.stderr
    combined_docker_scope = json.loads(docker_combined.stdout)["suppliedDockerConfiguration"]
    assert combined_docker_scope == {"maximumBytes": 65536, "liveWorkloadAssociation": False,
                                     "additionalDaemonRequests": False}
    assert subprocess.run([*command, "scan", "--module", "29", "--docker-config-evidence-stdin", "--dry-run"],
                          input="[]", capture_output=True, text=True, timeout=10).returncode == 2
    for arguments in (["scan", "--module", "02", "--confirm-local-docker"],
                      ["scan", "--profile", "full", "--confirm-local-docker"],
                      [*docker, "--confirm-local-docker"]):
        assert subprocess.run([*command, *arguments, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    platform_posture = ["scan", "--module", "22", "--confirm-platform-posture"]
    posture_plan = subprocess.run([*command, *platform_posture, "--dry-run"], capture_output=True, text=True, timeout=10)
    assert posture_plan.returncode == 0
    posture_scope = json.loads(posture_plan.stdout)["platformPosture"]
    assert posture_scope["localOnly"] and posture_scope["readOnly"]
    assert not posture_scope["remediation"] and not posture_scope["recoveryMaterial"]
    for arguments in (["scan", "--module", "02", "--confirm-platform-posture"],
                      ["scan", "--profile", "full", "--confirm-platform-posture"],
                      [*platform_posture, "--confirm-platform-posture"]):
        assert subprocess.run([*command, *arguments, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    winrm = ["scan", "--module", "27", "--confirm-winrm-metadata"]
    winrm_plan = subprocess.run([*command, *winrm, "--dry-run"], capture_output=True, text=True, timeout=10)
    assert winrm_plan.returncode == 0
    winrm_scope = json.loads(winrm_plan.stdout)["winRmMetadata"]
    assert winrm_scope["localOnly"] and winrm_scope["readOnly"] and winrm_scope["maximumListeners"] == 64
    assert not winrm_scope["remoteReachability"] and not winrm_scope["roleMembership"]
    for arguments in (["scan", "--module", "02", "--confirm-winrm-metadata"],
                      ["scan", "--profile", "full", "--confirm-winrm-metadata"],
                      [*winrm, "--confirm-winrm-metadata"]):
        assert subprocess.run([*command, *arguments, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    proxy = ["scan", "--module", "06", "--confirm-current-user-proxy"]
    proxy_preview = subprocess.run([*command, *proxy, "--dry-run"], capture_output=True, text=True, timeout=10)
    assert proxy_preview.returncode == 0, proxy_preview.stderr
    proxy_plan = json.loads(proxy_preview.stdout)["currentUserProxy"]
    assert proxy_plan["manualFlagOnly"] and proxy_plan["currentUserOnly"] and proxy_plan["readOnly"]
    assert not proxy_plan["effectiveRouting"] and not proxy_plan["networkRequests"]
    for args in (["scan", "--profile", "full", "--confirm-current-user-proxy"],
                 ["scan", "--module", "08", "--confirm-current-user-proxy"],
                 [*proxy, "--confirm-current-user-proxy"]):
        assert subprocess.run([*command, *args, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    rdp = ["scan", "--module", "06", "--confirm-local-rdp-policy"]
    rdp_preview = subprocess.run([*command, *rdp, "--confirm-current-user-proxy", "--dry-run"],
                                 capture_output=True, text=True, timeout=10)
    assert rdp_preview.returncode == 0, rdp_preview.stderr
    both_network = json.loads(rdp_preview.stdout)
    assert both_network["currentUserProxy"] == proxy_plan
    assert both_network["localRdpPolicy"] == {"approved": True, "readOnly": True, "localOnly": True,
                                              "maxRegistryValues": 2, "listenerChecks": False,
                                              "networkRequests": False}
    for arguments in ([*rdp, "--confirm-local-rdp-policy"],
                      ["scan", "--module", "08", "--confirm-local-rdp-policy"],
                      ["scan", "--profile", "full", "--confirm-local-rdp-policy"]):
        assert subprocess.run([*command, *arguments, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    vpn = ["scan", "--module", "06", "--confirm-current-user-vpn"]
    vpn_preview = subprocess.run([*command, *vpn, "--confirm-current-user-proxy", "--confirm-local-rdp-policy",
                                  "--dry-run"], capture_output=True, text=True, timeout=10)
    assert vpn_preview.returncode == 0, vpn_preview.stderr
    all_network = json.loads(vpn_preview.stdout)
    assert all_network["currentUserProxy"] == proxy_plan
    assert all_network["localRdpPolicy"] == both_network["localRdpPolicy"]
    assert all_network["currentUserVpn"] == {"approved": True, "readOnly": True, "currentUserOnly": True,
                                              "maximumProfiles": 4096, "maximumSeconds": 15, "connectionChecks": False}
    for arguments in ([*vpn, "--confirm-current-user-vpn"],
                      ["scan", "--profile", "full", "--confirm-current-user-vpn"],
                      ["scan", "--module", "08", "--confirm-current-user-vpn"]):
        assert subprocess.run([*command, *arguments, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    local_tables = ["scan", "--module", "06", "--confirm-local-endpoint-tables"]
    tables_preview = subprocess.run([*command, *local_tables, "--confirm-current-user-vpn", "--dry-run"],
                                    capture_output=True, text=True, timeout=10)
    assert tables_preview.returncode == 0, tables_preview.stderr
    tables_plan = json.loads(tables_preview.stdout)
    assert tables_plan["currentUserVpn"] == all_network["currentUserVpn"]
    assert tables_plan["localEndpointTables"] == {"approved": True, "readOnly": True, "localOnly": True,
        "ipv4": True, "ipv6": True, "tcp": True, "udp": True, "maximumRowsPerTable": 8192,
        "maximumBytesPerTable": 1048576, "addressesOrPortsExported": False, "pidValuesExported": False,
        "networkRequests": False}
    for arguments in ([*local_tables, "--confirm-local-endpoint-tables"],
                      ["scan", "--module", "08", "--confirm-local-endpoint-tables"],
                      ["scan", "--profile", "full", "--confirm-local-endpoint-tables"]):
        assert subprocess.run([*command, *arguments, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    process_identity = ["scan", "--module", "10", "--process-id", "987654",
                        "--process-start-utc", "2020-01-01T00:00:00.1234567Z"]
    process_plan = subprocess.run([*command, *process_identity, "--confirm-process-identity", "--dry-run"],
                                   capture_output=True, text=True, timeout=10)
    assert process_plan.returncode == 0, process_plan.stderr
    assert "987654" not in process_plan.stdout and "2020-01-01" not in process_plan.stdout
    assert json.loads(process_plan.stdout)["processIdentity"] == {"approved": True, "readOnly": True,
        "maximumProcesses": 1, "requireCreationTime": True, "readProcessMemory": False, "exportIdentifiers": False}
    for arguments in (process_identity, [*process_identity, "--confirm-process-identity", "--process-id", "4"],
                      ["scan", "--module", "10", "--confirm-process-identity", "--process-id", "4"],
                      [*process_identity[:6], "2020-01-01T00:00:00", "--confirm-process-identity"]):
        assert subprocess.run([*command, *arguments, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    db_files = ["scan", "--module", "14", "--db-file-root", r"D:\SampleDatabases",
                "--db-file", "sample.mdf", "--db-file", "sample.ldf"]
    db_file_preview = subprocess.run([*command, *db_files, "--confirm-db-file-metadata", "--dry-run"],
                                     capture_output=True, text=True, timeout=10)
    assert db_file_preview.returncode == 0, db_file_preview.stderr
    db_file_scope = json.loads(db_file_preview.stdout)["databaseFileMetadata"]
    assert db_file_scope == {"approved": True, "count": 2, "maximumFiles": 16, "attributesOnly": True,
                             "readContents": False, "connectToEngine": False,
                             "applicationAssociationsStdin": False}
    assert "SampleDatabases" not in db_file_preview.stdout and "sample.mdf" not in db_file_preview.stdout
    for extra in (["--db-file", r"sub\nested.mdf"], ["--db-file", "SAMPLE.LDF"], ["--db-file", "notes.txt"],
                  ["--db-file", "sample.db:stream"], ["--confirm-db-file-metadata"]):
        refused = subprocess.run([*command, *db_files, "--confirm-db-file-metadata", *extra, "--dry-run"],
                                 capture_output=True, timeout=10)
        assert refused.returncode == 2
    assert subprocess.run([*command, *db_files, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    association_args = [*db_files, "--confirm-db-file-metadata", "--db-app-associations-stdin"]
    association_preview = subprocess.run([*command, *association_args, "--dry-run"], input="not-read",
                                         capture_output=True, text=True, timeout=10)
    assert association_preview.returncode == 0, association_preview.stderr
    assert json.loads(association_preview.stdout)["databaseFileMetadata"]["applicationAssociationsStdin"]
    assert subprocess.run([*command, *db_files, "--db-app-associations-stdin", "--dry-run"], input="[]",
                          capture_output=True, text=True, timeout=10).returncode == 2

    sql_registration = ["scan", "--module", "14", "--confirm-local-sql-registrations"]
    sql_preview = subprocess.run([*command, *sql_registration, "--dry-run"], capture_output=True, text=True, timeout=10)
    assert sql_preview.returncode == 0, sql_preview.stderr
    sql_scope = json.loads(sql_preview.stdout)["sqlServerRegistrations"]
    assert sql_scope == {"approved": True, "readOnly": True, "localOnly": True, "viewCount": 2,
                         "readNamesOrValues": False, "connectToEngine": False}
    combined_db = subprocess.run([*command, *db_files, "--confirm-db-file-metadata",
                                  "--confirm-local-sql-registrations", "--dry-run"],
                                 capture_output=True, text=True, timeout=10)
    assert combined_db.returncode == 0, combined_db.stderr
    assert json.loads(combined_db.stdout)["sqlServerRegistrations"] == sql_scope
    assert json.loads(combined_db.stdout)["databaseFileMetadata"] == db_file_scope
    for arguments in ([*sql_registration, "--confirm-local-sql-registrations"],
                      ["scan", "--module", "11", "--confirm-local-sql-registrations"],
                      ["scan", "--profile", "full", "--confirm-local-sql-registrations"]):
        assert subprocess.run([*command, *arguments, "--dry-run"], capture_output=True, timeout=10).returncode == 2

    features = ["scan", "--module", "08", "--confirm-windows-features"]
    feature_plan = subprocess.run([*command, *features, "--dry-run"], capture_output=True, text=True, timeout=10)
    assert feature_plan.returncode == 0
    assert json.loads(feature_plan.stdout)["windowsFeatures"]["maximumRows"] == 8192
    for arguments in (["scan", "--module", "02", "--confirm-windows-features"],
                      ["scan", "--profile", "full", "--confirm-windows-features"],
                      [*features, "--confirm-windows-features"]):
        refused = subprocess.run([*command, *arguments, "--dry-run"], capture_output=True, text=True, timeout=10)
        assert refused.returncode == 2

    appx_current_user = ["scan", "--module", "08", "--confirm-appx-current-user"]
    appx_preview = subprocess.run([*command, *appx_current_user, "--dry-run"], capture_output=True, text=True, timeout=10)
    assert appx_preview.returncode == 0, appx_preview.stderr
    appx_scope = json.loads(appx_preview.stdout)["appxPackages"]
    assert appx_scope["currentUserOnly"] and appx_scope["readOnly"]
    assert appx_scope["maximumPackages"] == 8192 and appx_scope["maximumSeconds"] == 15
    for arguments in (["scan", "--module", "02", "--confirm-appx-current-user"],
                      ["scan", "--profile", "full", "--confirm-appx-current-user"],
                      [*appx_current_user, "--confirm-appx-current-user"]):
        refused = subprocess.run([*command, *arguments, "--dry-run"], capture_output=True, timeout=10)
        assert refused.returncode == 2

    portable_markers = ["scan", "--module", "08", "--portable-app-root", r"D:\Portable",
                        "--portable-app-marker", "one.exe", "--portable-app-marker", "two.EXE"]
    portable_preview = subprocess.run([*command, *portable_markers, "--confirm-portable-app-markers", "--dry-run"],
                                      text=True, capture_output=True, timeout=10)
    assert portable_preview.returncode == 0, portable_preview.stderr
    portable_scope = json.loads(portable_preview.stdout)["portableAppMarkers"]
    assert portable_scope == {"approved": True, "count": 2, "maximumMarkers": 16,
                              "attributesOnly": True, "enumeration": False, "readsContent": False}
    assert "Portable" not in portable_preview.stdout and "one.exe" not in portable_preview.stdout
    for extra in (["--portable-app-marker", r"nested\bad.exe"], ["--portable-app-marker", "ONE.EXE"],
                  ["--portable-app-marker", "notes.txt"], ["--portable-app-marker", "bad.exe:stream"],
                  ["--confirm-portable-app-markers"]):
        rejected = subprocess.run([*command, *portable_markers, "--confirm-portable-app-markers", *extra,
                                   "--dry-run"], capture_output=True, timeout=10)
        assert rejected.returncode == 2
    combined = subprocess.run([*command, *portable_markers, "--confirm-portable-app-markers",
                               "--confirm-appx-current-user", "--confirm-windows-features", "--dry-run"],
                              text=True, capture_output=True, timeout=10)
    assert combined.returncode == 0, combined.stderr
    combined_plan = json.loads(combined.stdout)
    assert len(combined_plan["modules"]) == 1
    assert combined_plan["portableAppMarkers"] == portable_scope
    assert combined_plan["appxPackages"] == appx_scope
    assert combined_plan["windowsFeatures"] == json.loads(feature_plan.stdout)["windowsFeatures"]
    no_marker_consent = subprocess.run([*command, *portable_markers, "--dry-run"], capture_output=True, timeout=10)
    assert no_marker_consent.returncode == 2

    posture = ["scan", "--module", "02", "--confirm-os-posture"]
    posture_plan = subprocess.run([*command, *posture, "--os-recovery-config", "disabled",
                                   "--os-recovery-availability", "available", "--dry-run"],
                                  capture_output=True, text=True, timeout=10)
    assert posture_plan.returncode == 0
    posture_preview = json.loads(posture_plan.stdout)["osPosture"]
    assert posture_preview["declaredRecoveryConfiguration"] is False
    assert posture_preview["declaredRecoveryAvailability"] == "Available"
    combined_os = subprocess.run([*command, *posture, "--confirm-os-identity", "--dry-run"],
                                 capture_output=True, text=True, timeout=10)
    assert combined_os.returncode == 0 and json.loads(combined_os.stdout)["osIdentity"]["approved"]
    for arguments in (["scan", "--module", "02", "--os-recovery-config", "enabled"],
                      ["scan", "--module", "01", "--confirm-os-posture"],
                      [*posture, "--os-recovery-config", "unknown"],
                      [*posture, "--os-recovery-availability", "available", "--os-recovery-availability", "unavailable"]):
        denied = subprocess.run([*command, *arguments, "--dry-run"], capture_output=True, text=True, timeout=10)
        assert denied.returncode == 2

    iis = ["scan", "--module", "11", "--iis-folder", r"C:\Sites\EMI_TEST_ROOT"]
    dry = subprocess.run([*command, *iis, "--iis-neighbor", r"C:\Sites\EMI_TEST_OTHER", "--dry-run"],
                         capture_output=True, text=True, timeout=10)
    assert dry.returncode == 0 and json.loads(dry.stdout)[0]["availability"] == "Partial"
    assert "EMI_TEST_" not in dry.stdout
    for extra in ([], ["--iis-neighbor", r"C:\Sites\EMI_TEST_ROOT", "--confirm-iis-metadata"]):
        invalid = subprocess.run([*command, *iis, *extra], capture_output=True, text=True, timeout=10)
        assert invalid.returncode == 2 and "EMI_TEST_" not in invalid.stderr
    drive = subprocess.run([*command, "scan", "--module", "11", "--iis-folder", "C:\\", "--dry-run"],
                           capture_output=True, text=True, timeout=10)
    assert drive.returncode == 2

    content_only = subprocess.run([*command, *iis, "--confirm-iis-config-content"], capture_output=True,
                                  text=True, timeout=10)
    assert content_only.returncode == 2, "Content confirmation cannot replace metadata confirmation"
    config_plan = subprocess.run([*command, *iis, "--confirm-iis-metadata", "--confirm-iis-config-content", "--dry-run"],
                                 capture_output=True, text=True, timeout=10)
    assert config_plan.returncode == 0 and "EMI_TEST_" not in config_plan.stdout

    selection = [*command, *iis, "--iis-folder", r"C:\Sites\Unused",
                 "--iis-neighbor", r"C:\Sites\EMI_TEST_OTHER", "--iis-topology-stdin", "--dry-run"]
    xml = r"""<configuration><system.applicationHost>
        <applicationPools><add name="fixture-pool"/></applicationPools>
        <sites><site name="FIXTURE_SITE_NAME">
          <application path="/" applicationPool="fixture-pool">
            <virtualDirectory path="/" physicalPath="C:\Sites\EMI_TEST_ROOT"/>
            <virtualDirectory path="/assets" physicalPath="C:\Sites\Unused"/>
          </application>
          <application path="/foreign" applicationPool="fixture-pool">
            <virtualDirectory path="/" physicalPath="C:\Sites\EMI_TEST_ROOT_Adjacent"/>
          </application>
        </site></sites></system.applicationHost></configuration>"""
    result = subprocess.run(selection, input=xml, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0 and json.loads(result.stdout) == {
        "module": "11", "matchedRoots": 1, "rejectedDeclarations": 1, "ambiguousDeclarations": 0, "selectedFolders": 2,
        "declaredApplicationPlacements": 1, "approvedRootsWithMultipleApplications": 0
    }
    assert not any(term in result.stdout for term in ("EMI_TEST_", "FIXTURE_SITE_NAME", "Unused"))
    shared = xml.replace(r'C:\Sites\EMI_TEST_ROOT_Adjacent', r'C:\Sites\EMI_TEST_ROOT')
    paired = subprocess.run([*selection, "--module", "12"], input=shared, capture_output=True, text=True, timeout=10)
    assert paired.returncode == 0 and json.loads(paired.stdout)["declaredApplicationPlacements"] == 2
    assert json.loads(paired.stdout)["approvedRootsWithMultipleApplications"] == 1
    assert "EMI_TEST_ROOT" not in paired.stdout and "FIXTURE_SITE_NAME" not in paired.stdout
    no_match = subprocess.run(selection, input=xml.replace(r'physicalPath="C:\Sites\EMI_TEST_ROOT"',
                               r'physicalPath="C:\Sites\Another"'), capture_output=True, text=True, timeout=10)
    assert no_match.returncode == 0 and json.loads(no_match.stdout)["selectedFolders"] == 0
    ambiguous = xml.replace(r'<virtualDirectory path="/assets" physicalPath="C:\Sites\Unused"/>',
                            r'<virtualDirectory path="/" physicalPath="C:\Sites\Unused"/>')
    rejected = subprocess.run(selection, input=ambiguous, capture_output=True, text=True, timeout=10)
    assert rejected.returncode == 0 and json.loads(rejected.stdout)["ambiguousDeclarations"] == 1
    assert json.loads(rejected.stdout)["selectedFolders"] == 0
    for payload in (b"<configuration", b" " * (128 * 1024 + 1), b"\xff"):
        invalid = subprocess.run(selection, input=payload, capture_output=True, timeout=10)
        assert invalid.returncode == 2 and b"input rejected" in invalid.stderr

    accepted_peer = subprocess.run([*command, *iis, "--iis-peer-parent", r"C:\Sites", "--dry-run"],
                                   capture_output=True, text=True, timeout=10)
    assert accepted_peer.returncode == 0
    for invalid_parent in ("C:\\", r"C:\Sites\NotParent", r"D:\Sites"):
        rejected_peer = subprocess.run([*command, *iis, "--iis-peer-parent", invalid_parent, "--dry-run"],
                                       capture_output=True, text=True, timeout=10)
        assert rejected_peer.returncode == 2, "Only exact direct parent paths should be accepted"
    narrowed = [*command, *iis, "--iis-folder", r"C:\Other\Unused",
                "--iis-peer-parent", r"C:\Other", "--iis-peer-parent", r"C:\Sites", "--iis-topology-stdin", "--dry-run"]
    narrowed_result = subprocess.run(narrowed, input=xml, capture_output=True, text=True, timeout=10)
    assert narrowed_result.returncode == 0 and json.loads(narrowed_result.stdout)["selectedFolders"] == 2
    assert "Unused" not in narrowed_result.stdout and "Other" not in narrowed_result.stdout

    data = ["scan", "--module", "19", "--data-root", "D:\\"]
    data_plan = subprocess.run([*command, *data, "--dry-run"], capture_output=True, text=True, timeout=10)
    assert data_plan.returncode == 0
    scoped_preview = json.loads(data_plan.stdout)
    assert scoped_preview["modules"][0]["id"] == "19"
    assert scoped_preview["metadata"]["roots"] == 1 and not scoped_preview["metadata"]["approved"]
    assert scoped_preview["metadata"]["budget"]["entries"] == 20000
    assert scoped_preview["metadata"]["budget"]["depth"] == 12
    assert scoped_preview["metadata"]["budget"]["seconds"] == 30
    assert scoped_preview["exactFileContent"]["files"] == 0
    reduced = subprocess.run([*command, *data, "--data-max-entries", "5", "--data-max-depth", "2",
                              "--data-max-seconds", "3", "--dry-run"], capture_output=True, text=True, timeout=10)
    assert reduced.returncode == 0
    reduced_budget = json.loads(reduced.stdout)["metadata"]["budget"]
    assert (reduced_budget["entries"], reduced_budget["depth"], reduced_budget["seconds"]) == (5, 2, 3)
    for extra in (["--data-max-entries", "20001"], ["--data-max-depth", "13"], ["--data-max-seconds", "0"]):
        refused = subprocess.run([*command, *data, *extra, "--dry-run"], capture_output=True, text=True, timeout=10)
        assert refused.returncode == 2, "Over-limit and zero budgets are rejected"
    for tail in ([], ["--data-root", r"D:\Nested", "--dry-run"],
                 ["--data-root", r"E:\Recovery", "--dry-run"]):
        invalid_data = subprocess.run([*command, *data, *tail], capture_output=True, text=True, timeout=10)
        assert invalid_data.returncode == 2, "Unconfirmed, overlapping, and protected paths must be rejected"
    combined = ["scan", "--profile", "full", "--data-root", "D:\\"]
    full_plan = subprocess.run([*command, *combined, "--dry-run"], capture_output=True, text=True, timeout=10)
    assert full_plan.returncode == 0
    full_rows = {row["id"]: row for row in json.loads(full_plan.stdout)["modules"]}
    assert len(full_rows) == 40 and full_rows["19"]["availability"] == "Partial"
    assert full_rows["01"]["availability"] == "Partial" and full_rows["40"]["availability"] == "NotSupported"
    for arguments in (combined, ["scan", "--profile", "quick", "--data-root", "D:\\", "--dry-run"]):
        refused = subprocess.run([*command, *arguments], capture_output=True, text=True, timeout=10)
        assert refused.returncode == 2, "Full without confirmation and unsupported profiles are rejected"
    attached_plan = subprocess.run([*command, *combined, "--confirm-data-metadata", "--data-config-stdin", "json", "--dry-run"],
                                   input="", capture_output=True, text=True, timeout=10)
    assert attached_plan.returncode == 0 and len(json.loads(attached_plan.stdout)["modules"]) == 40
    for extra in (["--data-config-stdin", "json"], ["--data-config-stdin", "pdf", "--confirm-data-metadata"]):
        refused = subprocess.run([*command, *combined, *extra, "--dry-run"],
                                 input="", capture_output=True, text=True, timeout=10)
        assert refused.returncode == 2, "Supplied-content plans require confirmation and a supported declared format"
    pdf = subprocess.run([*command, "inspect-config", "--format", "text"], input="%PDF-1.7\nfixture",
                         capture_output=True, text=True, timeout=10)
    assert pdf.returncode == 1 and json.loads(pdf.stdout)["coverage"] == "UnsupportedFormat"
    multiple = ["scan", "--profile", "full", "--data-root", r"D:\ProjectA", "--data-root", r"E:\ProjectB",
                "--confirm-data-metadata", "--data-config-file", r"D:\ProjectA\appsettings.json",
                "--data-config-file", r"E:\ProjectB\notes.txt", "--confirm-data-config-files", "--dry-run"]
    multifolder = subprocess.run([*command, *multiple], capture_output=True, text=True, timeout=10)
    assert multifolder.returncode == 0
    multi_preview = json.loads(multifolder.stdout)
    assert len(multi_preview["modules"]) == 40 and multi_preview["metadata"]["roots"] == 2
    assert multi_preview["exactFileContent"]["files"] == 2 and multi_preview["exactFileContent"]["approved"]
    assert multi_preview["exactFileContent"]["maximumBytes"] == 102400
    assert multi_preview["exactFileContent"]["maximumSeconds"] == 30
    for invalid in (r"E:\ProjectB\nested\notes.txt", r"E:\Outside\notes.txt", r"E:\ProjectB\manual.pdf"):
        denied = subprocess.run([*command, *[invalid if arg == r"E:\ProjectB\notes.txt" else arg for arg in multiple]],
                                capture_output=True, text=True, timeout=10)
        assert denied.returncode == 2, "Unselected, nested and unsupported files must not be accepted"
    content_only = ["scan", "--module", "19", "--confirm-data-config-files", "--dry-run"]
    for i in range(1, 65):
        folder = f"D:\\Project{i}"
        content_only += ["--data-config-folder", folder, "--data-config-file", folder + "\\notes.txt"]
    sixty_four = subprocess.run([*command, *content_only], capture_output=True, text=True, timeout=10)
    assert sixty_four.returncode == 0
    exact_preview = json.loads(sixty_four.stdout)
    assert exact_preview["modules"][0]["availability"] == "Partial"
    assert exact_preview["exactFileContent"]["files"] == 64 and exact_preview["metadata"]["roots"] == 0
    for extra in (["--data-config-folder", r"D:\Project65"], ["--data-config-file", r"D:\Project64\second.txt"]):
        over = subprocess.run([*command, *content_only, *extra], capture_output=True, text=True, timeout=10)
        assert over.returncode == 2, "The 65th folder or file must be rejected before any content is read"
    default_data = subprocess.run([*command, "scan", "--module", "19", "--dry-run"], capture_output=True,
                                  text=True, timeout=10)
    assert json.loads(default_data.stdout)[0]["availability"] == "NotSupported", "Default scans must not enable inventory"

    rules = subprocess.check_output([*command, "inspect-config", "--list-rules"], text=True, timeout=10)
    assert len({rule["id"] for rule in json.loads(rules)}) == 300
    inference = subprocess.run([*command, "inspect-config", "--format", "text"],
                               input="password=CLI_PRIVATE_CANARY\ncredential_storage=encrypted\n",
                               capture_output=True, text=True, timeout=10)
    assert inference.returncode == 0 and "CLI_PRIVATE_CANARY" not in inference.stdout
    assert {row["outcome"] for row in json.loads(inference.stdout)["findings"]} >= {
        "PotentiallySensitiveLabel", "DeclaredEncryptedUnverified"
    }

    def inspect_manifest(text):
        return subprocess.run([*command, "inspect-msix-manifest"], input=text,
                              capture_output=True, text=True, timeout=10)
    appx = ('<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">'
            '<Identity Name="PRIVATE_CANARY_ID" Publisher="PRIVATE_CANARY_PUBLISHER"'
            ' Version="1.2.3.4" ProcessorArchitecture="x64"/>'
            '<Applications><Application Executable="PRIVATE_CANARY_EXE"/></Applications>'
            '<Dependencies><PackageDependency Name="PRIVATE_CANARY_DEP"/></Dependencies></Package>')
    observed_manifest = inspect_manifest(appx)
    assert observed_manifest.returncode == 0 and "PRIVATE_CANARY" not in observed_manifest.stdout
    manifest_rows = {r["field"]: r.get("value") for r in json.loads(observed_manifest.stdout)["observations"]}
    assert manifest_rows["declaredVersion"] == "1.2.3.4" and manifest_rows["declaredArchitecture"] == "x64"
    assert manifest_rows["applicationDeclarations"] == 1 and manifest_rows["packageDependencyDeclarations"] == 1
    for raw, expected in (("", "Absent"), ("<Package>", "InvalidXml"),
                          ("<!DOCTYPE Package>" + appx, "InvalidXml"), (" " * 65537, "LimitExceeded")):
        result = inspect_manifest(raw)
        assert result.returncode == 0 and not result.stderr
        rows = {r["field"]: r.get("value") for r in json.loads(result.stdout)["observations"]}
        assert rows["manifestStatus"] == expected and rows.get("declaredVersion") is None
    # The supplied-only inventory command accepts fixed categories, never host identifiers.
    from datetime import datetime, timezone
    captured = datetime.now(timezone.utc).isoformat()
    def imported(module, document):
        raw = document if isinstance(document, str) else json.dumps(document)
        return subprocess.run([*command, "inspect-supplied-inventory", "--module", module],
                              input=raw, capture_output=True, text=True, timeout=10)
    network = {"capturedAt": captured, "proxy": {"coverage": "Observed", "declaration": "ExplicitlyDisabled"},
               "vpnProfile": {"coverage": "AccessDenied", "declaration": None}, "remoteAccessPolicy": None}
    supplied_network = imported("06", network)
    assert supplied_network.returncode == 0, supplied_network.stderr
    network_result = json.loads(supplied_network.stdout)
    assert "not independently verified" in network_result["coverage"]
    network_rows = {r["entity"]: (r.get("value"), r["valueStatus"]) for r in network_result["observations"]}
    assert network_rows == {"network.approvedConfiguration.Proxy": ("ExplicitlyDisabled", "Present"),
                            "network.approvedConfiguration.VpnProfile": (None, "NotAccessible")}
    alternate = imported("06", {**network, "proxy": {"coverage": "Observed", "declaration": "NotDeclared"},
                    "remoteAccessPolicy": {"coverage": "Unsupported", "declaration": None}})
    assert alternate.returncode == 0, alternate.stderr
    alternate_rows = {r["entity"]: (r.get("value"), r["valueStatus"])
                      for r in json.loads(alternate.stdout)["observations"]}
    assert alternate_rows["network.approvedConfiguration.Proxy"] == ("NotDeclared", "Present")
    assert alternate_rows["network.approvedConfiguration.RemoteAccessPolicy"] == (None, "NotSupported")
    for invalid_network in (
        {**network, "proxy": {"coverage": "Observed", "declaration": None}},
        {**network, "vpnProfile": {"coverage": "AccessDenied", "declaration": "Declared"}},
        {**network, "proxy": {**network["proxy"], "server": "PRIVATE_CANARY"}},
        {**network, "proxy": None, "vpnProfile": None},
    ):
        rejected = imported("06", invalid_network)
        assert rejected.returncode == 2 and not rejected.stdout and "PRIVATE_CANARY" not in rejected.stderr
    software = {"capturedAt": captured,
                "installedPackages": {"coverage": "Observed", "count": 0},
                "enabledFeatures": {"coverage": "AccessDenied", "count": None},
                "portableMarkers": [{"state": "Present"}, {"state": "Unsupported"}]}
    supplied_software = imported("08", software)
    assert supplied_software.returncode == 0, supplied_software.stderr
    software_rows = {r["field"]: r for r in json.loads(supplied_software.stdout)["observations"]
                     if r["field"] != "evidenceCoverage"}
    assert software_rows["observedInstalledPackageCount"]["value"] == 0
    assert software_rows["enabledFeatureCount"]["valueStatus"] == "NotAccessible"
    assert software_rows["observedPresentMarkerCount"]["value"] == 1
    assert software_rows["unsupportedMarkerCount"]["value"] == 1
    assert software_rows["portableMarkerCount"].get("value") is None
    for invalid_software in (
        {**software, "enabledFeatures": {"coverage": "AccessDenied", "count": 0}},
        {**software, "installedPackages": {"coverage": "Observed", "count": 8193}},
        {**software, "portableMarkers": [{"state": "Present", "path": "PRIVATE_CANARY"}]},
        {**software, "portableMarkers": []},
    ):
        rejected = imported("08", invalid_software)
        assert rejected.returncode == 2 and not rejected.stdout and "PRIVATE_CANARY" not in rejected.stderr
    from datetime import timedelta
    traffic = {"capturedAt": captured,
               "startedAt": (datetime.fromisoformat(captured) - timedelta(seconds=2)).isoformat(),
               "durationTicks": 20_000_000, "captureComplete": False, "droppedEvents": 1,
               "events": [{"association": "SelectedInstance", "offsetTicks": 0, "direction": "Send", "bytes": 50, "protocol": "Tcp"},
                          {"association": "Unattributed", "offsetTicks": 1, "direction": "Receive", "bytes": 900}]}
    traffic_result = imported("10", traffic)
    assert traffic_result.returncode == 0, traffic_result.stderr
    traffic_rows = {r["field"]: r for r in json.loads(traffic_result.stdout)["observations"]}
    assert traffic_rows["trafficCoverage"]["value"] == "Partial"
    assert traffic_rows["observedSentBytes"]["value"] == 50 and traffic_rows["observedSentBytes"]["valueStatus"] == "Partial"
    assert traffic_rows["unattributedTrafficEventCount"]["value"] == 1
    assert traffic_rows["observedReceivedBytes"].get("value") is None
    assert traffic_rows["trafficProtocolCoverage"]["value"] == "Incomplete"
    assert traffic_rows["observedTcpSentBytes"]["value"] == 50 and traffic_rows["observedTcpSentBytes"]["valueStatus"] == "Partial"
    assert traffic_rows["observedUdpSentBytes"].get("value") is None
    assert traffic_rows["averageSentBytesPerSecond"].get("value") is None
    complete_traffic = imported("10", {**traffic, "captureComplete": True, "droppedEvents": 0,
                                      "events": [traffic["events"][0]]})
    assert complete_traffic.returncode == 0, complete_traffic.stderr
    complete_rates = {r["field"]: r for r in json.loads(complete_traffic.stdout)["observations"]}
    assert complete_rates["averageSentBytesPerSecond"]["value"] == 25
    assert complete_rates["averageReceivedBytesPerSecond"]["value"] == 0
    assert complete_rates["averageTcpSentBytesPerSecond"]["value"] == 25
    assert complete_rates["averageUdpReceivedBytesPerSecond"]["value"] == 0
    assert traffic_rows["averageTcpSentBytesPerSecond"].get("value") is None
    mixed_traffic = dict(traffic, captureComplete=True, droppedEvents=0,
        events=[traffic["events"][0],
                {"association": "SelectedInstance", "offsetTicks": 1, "direction": "Receive", "bytes": 12}])
    mixed = imported("10", mixed_traffic)
    assert mixed.returncode == 0, mixed.stderr
    mixed_rates = {r["field"]: r for r in json.loads(mixed.stdout)["observations"]}
    assert mixed_rates["averageReceivedBytesPerSecond"]["value"] == 6
    assert mixed_rates["averageTcpSentBytesPerSecond"].get("value") is None
    assert mixed_rates["averageUdpReceivedBytesPerSecond"].get("value") is None
    for invalid_traffic in (
        {**traffic, "events": [{**traffic["events"][0], "address": "PRIVATE_CANARY"}]},
        {**traffic, "events": [{**traffic["events"][0], "protocol": "PRIVATE_CANARY"}]},
        {**traffic, "events": [{**traffic["events"][0], "offsetTicks": 20_000_000}]},
        {**traffic, "durationTicks": 1}, {**traffic, "droppedEvents": -1},
    ):
        rejected = imported("10", invalid_traffic)
        assert rejected.returncode == 2 and not rejected.stdout and "PRIVATE_CANARY" not in rejected.stderr
    traffic_html_command = [*command, "inspect-supplied-inventory", "--module", "10", "--format", "html"]
    html = subprocess.run(traffic_html_command, input=json.dumps(traffic), capture_output=True, text=True, timeout=10)
    assert html.returncode == 0 and "<!doctype html>" in html.stdout.lower(), html.stderr
    assert "observedTcpSentBytes" in html.stdout and "Classification: Restricted" in html.stdout
    assert "supplied-process-traffic" in html.stdout and "No live trace or endpoint was queried." in html.stdout
    assert "Selected process traffic by direction" in html.stdout
    assert "<th scope=\"row\">Observed bytes</th><td>50 bytes (partial observation)</td><td>Not recorded</td>" in html.stdout
    assert "Not available for a partial sample" in html.stdout
    full_html = subprocess.run(traffic_html_command,
        input=json.dumps({**traffic, "captureComplete": True, "droppedEvents": 0, "events": [traffic["events"][0]]}),
        capture_output=True, text=True, timeout=10)
    assert full_html.returncode == 0, full_html.stderr
    assert "<th scope=\"row\">Average rate</th><td>25 bytes/second</td><td>0 bytes/second</td>" in full_html.stdout
    assert "<th scope=\"row\">TCP average rate</th><td>25 bytes/second</td><td>0 bytes/second</td>" in full_html.stdout
    mixed_html = subprocess.run(traffic_html_command, input=json.dumps(mixed_traffic),
        capture_output=True, text=True, timeout=10)
    assert mixed_html.returncode == 0, mixed_html.stderr
    assert "Not available without complete protocol classification" in mixed_html.stdout
    unknown_html = subprocess.run(traffic_html_command,
        input=json.dumps({**traffic, "captureComplete": True, "droppedEvents": None, "events": [traffic["events"][0]]}),
        capture_output=True, text=True, timeout=10)
    assert unknown_html.returncode == 0, unknown_html.stderr
    assert "Unknown coverage: event loss was not reported" in unknown_html.stdout
    assert "<th scope=\"row\">Dropped events</th><td>Not recorded</td>" in unknown_html.stdout
    assert "<th scope=\"row\">Observed bytes</th><td>50 bytes (partial observation)</td><td>Not recorded</td>" in unknown_html.stdout
    assert "Not available without confirmed coverage" in unknown_html.stdout
    rejected_html = subprocess.run(traffic_html_command,
        input=json.dumps({**traffic, "unknown": "PRIVATE_CANARY"}), capture_output=True, text=True, timeout=10)
    assert rejected_html.returncode == 2 and not rejected_html.stdout and "PRIVATE_CANARY" not in rejected_html.stderr
    database = {"capturedAt": captured, "instances": {"status": "Supplied", "count": 1},
                "databases": {"status": "Supplied", "count": 0},
                "schemas": {"status": "AccessDenied", "count": None}, "objects": None,
                "files": {"status": "Supplied", "roles": [{"role": "Data"}, {"role": "TransactionLog"}]}}
    supplied_database = imported("14", database)
    assert supplied_database.returncode == 0, supplied_database.stderr
    database_rows = {(r["entity"], r["field"]): r["value"]
                     for r in json.loads(supplied_database.stdout)["observations"]}
    assert database_rows["database.instances", "independentlyObservedInstances"] == 1
    assert database_rows["database.catalog.databases", "suppliedCatalogEntries"] == 0
    assert database_rows["database.catalog.schemas", "coverage"] == "AccessDenied"
    assert not any(key[0] == "database.catalog.objects" for key in database_rows)
    assert database_rows["database.fileMetadata", "transactionLogFileCount"] == 1
    for invalid_database in (
        {**database, "instances": {"status": "Supplied", "count": 257}},
        {**database, "schemas": {"status": "AccessDenied", "count": 0}},
        {**database, "files": {"status": "Supplied", "roles": [{"role": "Data", "path": "PRIVATE_CANARY"}]}},
        {**database, "files": {"status": "Supplied", "roles": [{"role": "Unspecified"}]}},
    ):
        rejected = imported("14", invalid_database)
        assert rejected.returncode == 2 and not rejected.stdout and "PRIVATE_CANARY" not in rejected.stderr
    service = {"capturedAt": captured, "members": [
        {"catalog": "Listed", "publisher": "Windows", "standard": "Visible", "elevated": "Visible"},
        {"catalog": "NotListed", "publisher": "Other", "standard": "AccessDenied", "elevated": "Visible"}]}
    supplied_services = imported("09", service)
    assert supplied_services.returncode == 0, supplied_services.stderr
    service_rows = json.loads(supplied_services.stdout)["observations"]
    assert any(r["field"] == "declaredOriginAssessment" and r["value"] == "BothReportWindowsOrigin" for r in service_rows)
    assert any(r["field"] == "AccessDeniedCount" and r["value"] == 1 for r in service_rows)
    container = {"capturedAt": captured, "engine": "Docker", "defaultLogging": "File", "members": [
        {"state": "Running", "coverage": "Observed", "logging": "File", "declaration": "ExplicitOverride"},
        {"state": "Stopped", "coverage": "AccessDenied", "logging": "Unknown", "declaration": "Unknown"}]}
    supplied_containers = imported("29", container)
    assert supplied_containers.returncode == 0, supplied_containers.stderr
    container_rows = json.loads(supplied_containers.stdout)["observations"]
    assert any(r["field"] == "loggingMemberDeclaredOverrideCount" and r["value"] == 1 for r in container_rows)
    assert any(r["field"] == "loggingMemberDeniedCount" and r["value"] == 1 for r in container_rows)
    resources = {"cpuMillicores": 250, "memoryBytes": None}
    second = {"cpuMillicores": None, "memoryBytes": 987654321}
    resource_result = imported("29", {**container, "members": [
        {**container["members"][0], "resourceLimits": resources},
        {**container["members"][1], "resourceLimits": second}]})
    assert resource_result.returncode == 0, resource_result.stderr
    resource_rows = {r["field"]: r.get("value") for r in json.loads(resource_result.stdout)["observations"]}
    assert resource_rows["cpuLimitEvidenceCount"] == 1 and resource_rows["memoryLimitEvidenceCount"] == 1
    assert resource_rows["inventoryMatchedMetadataCount"] == 2 and resource_rows["loggingMemberDeniedCount"] == 1
    assert "987654321" not in resource_result.stdout
    assert not any(r["field"] == "cpuLimitEvidenceCount" for r in container_rows)
    for invalid_limits in ({"cpuMillicores": 0, "memoryBytes": None},
                           {"cpuMillicores": 1024001, "memoryBytes": None},
                           {"cpuMillicores": None, "memoryBytes": 2 ** 50 + 1},
                           {"cpuMillicores": None, "memoryBytes": None},
                           {**resources, "mountPath": "PRIVATE_CANARY"}):
        rejected = imported("29", {**container, "members": [
            {**container["members"][0], "resourceLimits": invalid_limits}]})
        assert rejected.returncode == 2 and not rejected.stdout and "PRIVATE_CANARY" not in rejected.stderr
    topology = {"mounts": {"coverage": "Observed", "readOnly": 2, "writable": 0, "unknown": 1},
                "bindings": {"coverage": "AccessDenied", "tcp": None, "udp": None, "other": None}}
    assert not any(r["entity"] == "container.approvedMounts" for r in container_rows)
    topo_result = imported("29", {**container, "topology": topology})
    assert topo_result.returncode == 0, topo_result.stderr
    topo_rows = {(r["entity"], r["field"]): r.get("value")
                 for r in json.loads(topo_result.stdout)["observations"]}
    assert topo_rows["container.approvedMounts", "readOnlyMountCount"] == 2
    assert topo_rows["container.approvedMounts", "writableMountCount"] == 0
    assert topo_rows["container.approvedBindings", "coverage"] == "AccessDenied"
    assert ("container.approvedBindings", "tcpBindingCount") not in topo_rows
    over = imported("29", {**container, "topology": {**topology,
                   "mounts": {**topology["mounts"], "readOnly": 8192}}})
    assert over.returncode == 0 and "OutsideSourceBudget" in over.stdout and "readOnlyMountCount" not in over.stdout
    bad_topo = imported("29", {**container, "topology": {**topology,
                        "bindings": {**topology["bindings"], "host": "PRIVATE_CANARY"}}})
    assert bad_topo.returncode == 2 and not bad_topo.stdout and "PRIVATE_CANARY" not in bad_topo.stderr
    for module, invalid in (
        ("09", {**service, "host": "PRIVATE_CANARY"}),
        ("09", {**service, "members": service["members"] * 65}),
        ("09", {**service, "members": [{**service["members"][0], "catalog": "0"}]}),
        ("09", '{"capturedAt":"2026-01-01T00:00:00Z","members":[],"members":[]}'),
        ("29", {**container, "members": [{**container["members"][1], "logging": "File"}]}),
        ("29", " " * 65537),
    ):
        rejected = imported(module, invalid)
        assert rejected.returncode == 2 and not rejected.stdout and "PRIVATE_CANARY" not in rejected.stderr

    # Product SBOM output must match the independent canonical verifier.
    lock = {"version": 1, "dependencies": {"net10.0": {
        "Fixture.Root": {"type": "Direct", "resolved": "01.2.0.0+build", "dependencies": {"Fixture.Child": "2.0", "Unavailable": "1.0"}},
        "Fixture.Child": {"type": "Transitive", "resolved": "2.0.0-PRE.1"},
    }}}
    sbom_args = [*command, "export-sbom", "--candidate-version", "0.1.0", "--nuget-lock-stdin"]
    def export_sbom(value, args=sbom_args):
        raw = value if isinstance(value, str) else json.dumps(value)
        return subprocess.run(args, input=raw, capture_output=True, text=True, timeout=10)
    exported = export_sbom(lock)
    assert exported.returncode == 0, exported.stderr
    bom = json.loads(exported.stdout)
    assert bom["dependencies"] == [
        {"ref": "emi:candidate", "dependsOn": ["pkg:nuget/fixture.root@1.2.0"]},
        {"ref": "pkg:nuget/fixture.root@1.2.0", "dependsOn": ["pkg:nuget/fixture.child@2.0.0-pre.1"]},
    ]
    assert len(bom["components"]) == 2 and "Unavailable" not in exported.stdout
    assert all("licenses" not in component for component in bom["components"])
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
    from verify_candidate_evidence import verify_component_bytes
    assert verify_component_bytes(exported.stdout.encode(), "0.1.0", 3) == 2
    # In portable CI, the actual product bytes must also pass the pinned official schema.
    # Local invocations without the optional dependency retain the canonical verifier check.
    if os.environ.get("EMI_REQUIRE_OFFICIAL_SBOM_SCHEMA") == "1":
        from validate_candidate_sbom_schema import validate
        from export_candidate_components import component_evidence
        assert validate(exported.stdout.encode(), "0.1.0", 3)["component_records"] == 2
        properties = {row["name"]: row["value"] for row in bom["metadata"]["properties"]
                      if row["name"] != "emi:dependency:edge"}
        assert properties["emi:license:not-collected-count"] == "2"
        assert properties["emi:dependency:coverage"] == "supplied-only;absence-unknown"
        assert properties["emi:dependency:edge-count"] == "2"
        # Compare the native output with the independent supplied-inventory exporter.
        inventory = {"schema_version": 3, "packages": [
            {"id": "fixture.root", "version": "1.2.0", "relationships": ["direct"],
             "license": {"status": "not-collected"}},
            {"id": "fixture.child", "version": "2.0.0-pre.1", "relationships": ["transitive"],
             "license": {"status": "not-collected"}},
        ], "edges": [
            {"from": "emi:candidate", "to": "pkg:nuget/fixture.root@1.2.0", "source": "declared"},
            {"from": "pkg:nuget/fixture.root@1.2.0", "to": "pkg:nuget/fixture.child@2.0.0-pre.1", "source": "declared"},
        ]}
        assert bom == component_evidence(inventory, "0.1.0")
        # Supplied-license mode must retain a real conflict instead of asserting an SPDX ID.
        inventory["packages"][0].pop("license")
        inventory["packages"][0]["license_sources"] = [
            {"source": "package-metadata", "status": "declared", "id": "MIT"},
            {"source": "supplied-review", "status": "declared", "id": "Apache-2.0"},
        ]
        reconciled = component_evidence(inventory, "0.1.0")
        assert validate(json.dumps(reconciled).encode(), "0.1.0", 3)["component_records"] == 2
        root_component = next(row for row in reconciled["components"] if row["name"] == "fixture.root")
        assert "licenses" not in root_component
        assert {"name": "emi:license:coverage", "value": "conflicting"} in root_component["properties"]
    for invalid in (
        {"version": 99, "dependencies": {}},
        {"version": 1, "dependencies": {"net10.0": {}, "net9.0": {}}},
        {"version": 1, "dependencies": {"net10.0": {"Self": {
            "type": "Direct", "resolved": "1.0", "dependencies": {"Self": "1.0"}}}}},
        {"version": 1, "dependencies": {"net10.0": {"Invalid..Name": {"type": "Direct", "resolved": "1.0"}}}},
        '{"version":1,"version":1,"dependencies":{}}',
        " " * (1024 * 1024 + 1),
    ):
        rejected = export_sbom(invalid)
        assert rejected.returncode == 2 and not rejected.stdout, rejected.stderr
    rejected = export_sbom(lock, [*command, "export-sbom", "--candidate-version", "01.0.0", "--nuget-lock-stdin"])
    assert rejected.returncode == 2 and "Fixture.Root" not in rejected.stdout
    assert export_sbom(lock, sbom_args[:-1]).returncode == 2

    print("Interactive menu and delivery evidence, input validation, redirected CLI behavior, and snapshot comparison passed.")


if __name__ == "__main__":
    main()

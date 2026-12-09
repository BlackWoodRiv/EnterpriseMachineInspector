# Release helper commands

Run these Python 3.9+ helpers from the repository root. They support the [release verification checklist](release-verification.md) and [operator acceptance](release-acceptance.md). They don't need the Windows collector source or access to a production machine. Use a disposable fixture for scan-based checks.

## Export module coverage

```bash
python tools/export_module_coverage.py scratch/summary.json > scratch/module-coverage.csv
```

The [coverage exporter](../tools/export_module_coverage.py) reads an EMI 0.1.0 summary and emits only module ID and execution status. It omits observations and machine identifiers. It does not validate bundle integrity or establish that a scan was complete. Validate the original report separately if provenance or integrity matters.

## Compare command startup

```bash
python tests/MeasureReleaseStartup.py --executable artifacts/win-x64/emi.exe --repeats 10 > scratch/startup-baseline.json
python tests/MeasureReleaseStartup.py --executable artifacts/win-x64-candidate/emi.exe --repeats 10 > scratch/startup-candidate.json
python tools/compare_startup_timings.py --baseline scratch/startup-baseline.json --candidate scratch/startup-candidate.json --same-host --tolerance-ms 10
```

Use the [timing harness](../tests/MeasureReleaseStartup.py) with trusted packages on the same Windows host, under matching conditions and sample counts. The [comparison helper](../tools/compare_startup_timings.py) returns 3 for a regression beyond the chosen tolerance and 1 for invalid or incompatible data. Record the tolerance before measuring. These commands exercise catalog and planning startup; they don't benchmark a live scan.

## Check a release artifact

```bash
python tools/candidate_checksums.py create --directory artifacts/win-x64 emi.exe > scratch/artifact-checksums.json
python tools/candidate_checksums.py verify --directory artifacts/win-x64 < scratch/artifact-checksums.json
```

The [checksum helper](../tools/candidate_checksums.py) verifies the named regular files against a manifest. Exit 0 means the hashes and sizes match; 1 means they differ; 2 means the input could not be verified. Obtain the expected manifest from a trusted source. Hashes alone cannot identify the publisher or replace signing.

These snippets use Bash-style redirection. Create the scratch directory first, keep release artifacts separate from scratch outputs, and advance a release only after checking the relevant gates.

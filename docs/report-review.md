# Review a verified EMI report

Use `review` with an existing report directory you control. It does not start a scan or change the report.

```powershell
emi.exe review --report C:\EMI-fixture\report
emi.exe review --report C:\EMI-fixture\report --format coverage-csv
emi.exe review --report C:\EMI-fixture\report --format coverage-text
```

With the default JSON format, the command returns the bundle's classification, counts for module execution statuses, and capacity assessments based on recorded module 03 and 04 evidence. Capacity thresholds are based on available space or memory: critical at 5% or below, warning above 5% through 15%. Disk output is counts by assessment. Memory output is an assessment status, not the amount of installed or available RAM. Missing, invalid, or incomplete evidence is not a healthy result. These are inspection hints, not a verdict on machine or app health.

CSV contains only `module_id,status` for validated, known, distinct modules. Text contains the same rows, ordered by module ID, in an aligned plain-text table. Neither format fills in omitted modules. JSON, CSV and text omit raw observations, host and scan identifiers, file paths and volume names. Keep the output within the source bundle's data-handling rules. Since CSV and text do not embed classification, preserve it separately if you share either export. If verification or projection fails, CSV and text write no header or rows to standard output; the JSON error code goes to standard error.

Exit codes: 0 means the projection succeeded, 2 means invalid usage, and 4 means the report could not be verified or projected. Use [the existing validation command](../README.md) to check bundle integrity independently. Verification checks the expected hashes in the bundle; it does not authenticate the publisher.

For counts of differences between **two** verified bundles, use `compare --summary-only` with `--confirm-same-machine` after independently confirming identity. The [release verification checklist](release-verification.md) tracks Windows compatibility and acceptance evidence separately.


## Excel workbook export

Export verified module coverage to an existing local directory:

```powershell
emi review --report C:\EMI\verified-report --format coverage-xlsx --output C:\EMI\exports
```

This opt-in command creates a new private subdirectory with
`module-coverage.xlsx`, a classification-bearing export `manifest.json`, and
`checksums.sha256`. It never adds files to the source report. The workbook
contains an overview with coverage counts and a Modules sheet with only
catalog IDs and statuses. It does not expose observations or machine or run
identifiers. The exported workbook retains the source's verified classification;
treat it accordingly when moving or sharing it. Its checksum can detect
changes but does not authenticate the publisher.

Success returns 0 and a JSON receipt giving the export directory. Bad
arguments return 2. Invalid source evidence or an unwritable or unverified
destination returns 4; do not treat an interrupted or failed write as a
complete export. Export is distinct from inspecting the original report;
`emi validate` still validates the original report bundle contract.

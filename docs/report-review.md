# Review a verified EMI report

Use `review` with an existing report directory you control. It does not start a scan or change the report.

```powershell
emi.exe review --report C:\EMI-fixture\report
emi.exe review --report C:\EMI-fixture\report --format coverage-csv
```

With the default JSON format, the command returns the bundle's classification, counts for module execution statuses, and capacity assessments based on recorded module 03 and 04 evidence. Capacity thresholds are based on available space or memory: critical at 5% or below, warning above 5% through 15%. Disk output is counts by assessment. Memory output is an assessment status, not the amount of installed or available RAM. Missing, invalid, or incomplete evidence is not a healthy result. These are inspection hints, not a verdict on machine or app health.

CSV contains only `module_id,status` for validated, known, distinct modules. JSON and CSV omit raw observations, host and scan identifiers, file paths and volume names. Keep the output within the source bundle's data-handling rules. Since CSV does not embed classification, preserve it separately if you share the export.

Exit codes: 0 means the projection succeeded, 2 means invalid usage, and 4 means the report could not be verified or projected. Use [the existing validation command](../README.md) to check bundle integrity independently. Verification checks the expected hashes in the bundle; it does not authenticate the publisher.

For counts of differences between **two** verified bundles, use `compare --summary-only` with `--confirm-same-machine` after independently confirming identity. The [release verification checklist](release-verification.md) tracks Windows compatibility and acceptance evidence separately.

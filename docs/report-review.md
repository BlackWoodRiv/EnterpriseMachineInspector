# Review a verified EMI report

Use `review` with an existing report directory you control. It does not start a scan or change the report.

```powershell
emi.exe review --report C:\EMI-fixture\report
emi.exe review --report C:\EMI-fixture\report --format coverage-csv
emi.exe review --report C:\EMI-fixture\report --format coverage-text
emi.exe review --report C:\EMI-fixture\report --format coverage-ndjson
```

With the default JSON format, the command returns the bundle's classification, counts for module execution statuses, and capacity assessments based on recorded module 03 and 04 evidence. Capacity thresholds are based on available space or memory: critical at 5% or below, warning above 5% through 15%. Disk output is counts by assessment. Memory output is an assessment status, not the amount of installed or available RAM. Missing, invalid, or incomplete evidence is not a healthy result. These are inspection hints, not a verdict on machine or app health.

CSV contains only `module_id,status` for validated, known, distinct modules. Text contains the same rows, ordered by module ID, in an aligned plain-text table. NDJSON emits the same two fields as compact objects, for example `{"moduleId":"01","status":"Success"}`, one LF-terminated record per module in module ID order. It has no header, array wrapper, or classification field. No coverage format fills in omitted modules. JSON and the stdout coverage formats omit raw observations, host and scan identifiers, file paths and volume names. Preserve classification separately when sharing CSV, text or NDJSON and follow the source bundle's data-handling rules. If verification or projection fails, CSV, text and NDJSON write nothing to standard output; the JSON error code goes to standard error.

Exit codes: 0 means the projection succeeded, 2 means invalid usage, and 4 means the report could not be verified or projected. Use [the existing validation command](../README.md) to check bundle integrity independently. Verification checks the expected hashes in the bundle; it does not authenticate the publisher.

For counts of differences between **two** verified bundles, use `compare --summary-only` with `--confirm-same-machine` after independently confirming identity. The [release verification checklist](release-verification.md) tracks Windows compatibility and acceptance evidence separately.


## Read configuration findings in the offline HTML

When a scan contains [normalized configuration-inference results](config-inference-rules.md), open **Findings availability** before expanding module details. The panel groups matches by category. Search by criterion ID or wording, and combine the category and evidence-status filters to narrow the results. The live count shows how many match. Clear the filters to restore all rows. Printing and the no-JavaScript view retain all findings.

A potentially sensitive label, declared plaintext, or hash-like structure is not a finding of actual stored data or a verified safety state. Raw values are not included. Generate a fresh report with the current binary; this UI does not rewrite an existing bundle. Coverage exports remain coverage-only and do not silently include the findings table.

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


### Opt-in eligible hardware worksheet

Use `--format coverage-hardware-xlsx` instead of `coverage-xlsx` with the same
verified input and separate existing `--output` directory. This adds only
eligible observed memory byte counts on a Hardware sheet. Larger integers
beyond Excel's exact numeric precision are stored as decimal text. It does
not export other observations, identifiers, native paths, or credentials.
If no eligible memory evidence was supplied, the command returns 4 with
`NoEligibleHardwareEvidence` and creates no files. The ordinary workbook
remains aggregate-only.


### Validate the exported workbook

```powershell
emi validate-workbook --export C:\EMI\exports\EMI-example
```

Pass the new export folder named in the JSON receipt, not the original
source report folder. The command reads the three fixed export files and
checks the bound workbook size, SHA-256, checksum record and classification
metadata. It does not open Excel, attest worksheet contents or authenticate
the publisher. It returns 0 for a matching export, 2 for invalid arguments
and 4 for unreadable or inconsistent evidence. `emi validate --report`
still validates the original HTML/JSON report bundle separately.

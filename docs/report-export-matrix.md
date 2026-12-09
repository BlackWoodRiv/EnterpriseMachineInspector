# Report and export matrix

Use these outputs with a local report bundle you control. The original bundle and the aggregate projections serve different purposes: an aggregate export deliberately omits observation values, host and run identifiers, and source paths. It does not reclassify the source as public.

| Output | How to get it | What it contains |
| --- | --- | --- |
| Offline HTML | Open the bundle's `index.html` in a browser | Dashboard with module navigation, search and status filters, plus reported details. The report remains browsable without JavaScript. Treat this as source evidence, not an aggregate export. |
| Source JSON | Open the bundle's `summary.json` in a local tool | Versioned structured scan report, including whatever observations the collectors supplied. Share only according to the source classification. |
| Review JSON | `review --report DIRECTORY [--format json]` | Verified classification, module counts, and aggregate storage and memory assessments. |
| Coverage CSV | `review --report DIRECTORY --format coverage-csv` | Only `module_id,status` for validated, observed runs. |
| Coverage text | `review --report DIRECTORY --format coverage-text` | The same module IDs and statuses in an aligned text table. |
| Coverage Excel | `review --report DIRECTORY --format coverage-xlsx --output EXISTING_LOCAL_DIRECTORY` | An actual `.xlsx` with an overview and Modules sheet, not a full-detail workbook. |
| PDF | Verify and open the HTML, then use the browser's print or Save as PDF function | A browser-created copy of the HTML. EMI does not generate native PDF, and the printout is not covered by the original bundle's checksums. |

## Commands

From the directory containing the Windows executable:

```powershell
.\emi.exe validate --report C:\EMI-fixture\report
.\emi.exe review --report C:\EMI-fixture\report
.\emi.exe review --report C:\EMI-fixture\report --format coverage-csv
.\emi.exe review --report C:\EMI-fixture\report --format coverage-text
.\emi.exe review --report C:\EMI-fixture\report --format coverage-xlsx --output C:\EMI-fixture\exports
```

The two directories in the workbook command must already exist and be under your control. Choose a separate export parent outside the report bundle. EMI creates a new protected subdirectory below that parent. It writes `module-coverage.xlsx`, a separate export `manifest.json`, and `checksums.sha256`. The manifest records classification, workbook byte length, and SHA-256; the checksum file records the same workbook digest. The successful JSON receipt includes the new directory, so avoid sharing that receipt if it exposes a local path. Keep the workbook under the source classification. CSV and text do not embed classification; preserve it separately wherever you store them.

For the workbook, compare the SHA-256 of `module-coverage.xlsx` with both the export manifest and checksum file; on Windows, `Get-FileHash -Algorithm SHA256` can calculate it. `emi validate` is for the original report bundle, not this separate export. Hash agreement detects changes against the supplied metadata; it does not authenticate the publisher. A failed or interrupted export is not a complete output. See the [review guide](report-review.md) for exit codes.

## Verification and limits

The [synthetic report review workflow](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48228452968) passed on Ubuntu and Windows Server 2022. It checked the aggregate formats, tamper rejection, workbook structure, digest, classification, and separation from the source bundle. This is not a Desktop Excel opening test, browser visual review, or evidence that arbitrary reports export successfully. Exporting eligible detailed findings and observations is separate future work under the [report experience plan](report-experience-plan.md); it is not enabled by these coverage commands.

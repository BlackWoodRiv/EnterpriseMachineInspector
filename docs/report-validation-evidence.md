# Report validation evidence

These successful hosted runs tested synthetic fixtures on specific commits.
Use them as evidence for those test cases, not as evidence about a report from
a different executable, an existing local HTML file, or a release candidate.

| Evidence | What passed | What was not verified |
| --- | --- | --- |
| [Hosted Chromium dashboard, run 48229705445](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48229705445), commit `2e7d558` | Synthetic offline dashboard on desktop (1280 px) and phone-width (320 px) viewports; local table scrolling, keyboard navigation and disclosures, search and status filters, print rendering, JavaScript-disabled access, and absence of unexpected requests or CSP violations. | The operator's existing HTML, an actual phone or different browser, a production report, and a fresh report from the shipped executable. |
| [Hosted review and workbook smoke, run 48228452968](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48228452968), commit `b589cf5` | Synthetic aggregate review and workbook export on Ubuntu and Windows Server 2022. The checks covered input integrity and tamper rejection, aggregate XLSX structure, export classification and digest, and separation from the source bundle. | Opening the workbook in desktop Excel, the later opt-in Hardware sheet, a production bundle, and the same checks against a different shipped candidate. |

The browser check exercises a generated fixture. It does not update a saved
`index.html`, identify which executable generated an existing report, or
explain why an operator sees a different dashboard.

## Separate check for a shipped package

1. Record the full candidate commit, executable SHA-256, OS build and
   architecture. Run that candidate in an authorized disposable environment
   against a synthetic or approved test setup. Write to a new report directory
   rather than overwriting or reusing the existing bundle.
2. Validate the new bundle, then open its own `index.html`. Record the
   browser/version and whether the expected overview, module navigation,
   search and status filters, and responsive layout are present. Keep the
   existing bundle available for a separate, read-only comparison if needed.
3. Exercise the intended export on that same candidate. Verify its
   classification, checksum and output separation using the
   [review guide](report-review.md). Record the input scope and workbook
   SHA-256.
4. Open the resulting workbook in desktop Excel and follow the
   [native workbook checklist](workbook-precision.md) when applicable.
   Record the Excel version, worksheet names, whether Excel requests a
   repair, and any precision or display discrepancies.

Record results against the actual candidate in the
[release evidence guide](release-report-evidence.md). Keep reports private;
record only the necessary evidence references and test outcomes. These
hosted runs do not close the shipped-package review or native Excel
acceptance checks.

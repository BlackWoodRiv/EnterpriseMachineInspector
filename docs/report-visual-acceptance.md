# Manual report visual acceptance

Use a disposable Windows VM or an approved test computer with synthetic data. This checklist is for browser and Desktop Excel acceptance. The [hosted report smoke](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48228452968) verifies synthetic output and workbook structure on its own runners, not what a user sees in a browser or Desktop Excel.

## Start with the intended package and a fresh report

1. Record the candidate Git SHA from the trusted build record, the full path of the executable you will invoke, the version it prints, and its SHA-256. Match the executable digest to the candidate artifact manifest. A version string can stay unchanged across builds; it is not proof of the Git SHA.
2. Run these examples from the candidate executable directory, changing the example paths to existing local folders you control. The scan starts local collection only on the approved disposable fixture. Exit 1 may still produce a valid partial report. Find the **new** report directory printed by the scan and substitute it for `C:\EMI-fixture\new-report`.

   ```powershell
   .\emi.exe version
   Get-FileHash -Path .\emi.exe -Algorithm SHA256
   .\emi.exe scan --profile quick --output C:\EMI-fixture\reports
   .\emi.exe validate --report C:\EMI-fixture\new-report
   ```

3. Open `index.html` from that exact new directory. Look for **EMI · Offline inventory**, **Scan overview**, **Module coverage**, **Reading this evidence**, and **Jump to a module**. Each card shows the module ID, name and execution status. All module details start closed. Choosing a card jumps to its heading without opening the details; click the heading or press Enter to open them. Use **Back to module navigation** from within an open section. With JavaScript enabled and module results present, use **Search module ID or title** and the execution-status filter together. The visible count changes as you filter; **Clear filters** restores the cards. Generating a new report does not rewrite a previously saved HTML file. If the output looks unchanged, compare the actual executable digest and opened report path before attributing a cause.

## Browser checks

| Scenario | What to check |
| --- | --- |
| Desktop | At about 1280 CSS pixels, scan status and classification are visible; selecting a card jumps to the right closed heading, and opening is a separate action. Search/status filters update counts and results, clear restores all modules, and denied/partial evidence is not presented as healthy. |
| Keyboard | Use Tab and Shift+Tab without a mouse. The skip link works, focus stays visible, filters, module summaries and return links are reachable, Enter or Space operates controls as appropriate, and no control traps focus. Look for labels and status text, not color alone. |
| Narrow screen | At 320 CSS pixels, read the overview and open several modules. Check wrapping and touch targets. Only deliberately wide evidence tables may scroll horizontally; the full page should not require horizontal scrolling. Try long mixed-direction labels and a zoomed view. |
| Offline kiosk, no JavaScript | Disable network access and browser JavaScript, or open in the target kiosk policy. Overview, module links and expandable details should still be usable. Search and status filters are not expected with scripts disabled. Record policy restrictions rather than bypassing them. |
| Print | For a full printout, first expand the details you want printed and preview all pages. A closed section prints its heading, not its evidence. Set a screen filter first to check that modules excluded **on screen** still appear in print. Check wrapping, repeated table headers where supported, and no clipping or omitted expanded observations. Use browser Save as PDF only; this is not a native EMI exporter. |

The [hosted Chromium run for the closed-by-default navigator](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48231983637) passed with synthetic data at desktop and mobile widths, including no-JavaScript and filter behavior. That run does not replace acceptance of a specific user report.

## Desktop Excel on Windows

Use a separate existing local export parent outside the report:

```powershell
.\emi.exe review --report C:\EMI-fixture\new-report --format coverage-xlsx --output C:\EMI-fixture\exports
```

Open `module-coverage.xlsx` from the directory in the successful export receipt using actual Desktop Excel. Keep the source report and original workbook unchanged. Check that the workbook opens without a repair prompt, **Overview** and **Modules** are present, status filters and frozen headers work, and leading zeros remain intact in IDs such as `01`. Compare counts and classification with review JSON, and compare the workbook digest with the manifest and checksum file. Aggregate counts should be numeric; IDs should be text. If a separate, later candidate explicitly includes a Hardware sheet, test only its documented values and precision, including large integer values against the verified source. Do not expect that sheet in the current coverage-only export.

## Record the result

For each case, record **Pass**, **Fail**, **Blocked**, or **Not run**, with the candidate SHA and artifact hash, Windows build, browser or Excel version, viewport or print settings where applicable, and sanitized evidence. Keep hosted checks separate from manual screenshots or operator observations. If Excel, a browser, a representative fixture, or the required permissions are unavailable, record that gap without converting a structural pass into visual acceptance.

See the [export matrix](report-export-matrix.md), [review command guide](report-review.md), and [release verification gates](release-verification.md).


## Identify the executable build

```powershell
.\emi.exe version --json
Get-FileHash .\emi.exe -Algorithm SHA256
```

Record the reported source commit when it is available and the binary hash.
A source archive may produce `sourceCommit: null`; the normal `version`
command on its own does not distinguish builds with the same version
number. The commit is build metadata, not a signature. Compare it to the
checkout used for the build and use the exact binary hash when checking
whether two executables are identical.

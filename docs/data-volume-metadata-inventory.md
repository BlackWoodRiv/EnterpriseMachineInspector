# Scoped data-volume metadata inventory

Use the Windows CLI to opt into recursive **metadata counts** for up to four explicitly selected fixed local data roots. A root can be a whole non-Windows drive letter or an individual folder. Overlapping roots, network paths and protected OS paths are rejected. No drive is selected automatically.

```powershell
emi scan --module 19 --data-root 'D:\' --confirm-data-metadata
emi scan --module 19 --data-root 'E:\Projects' --dry-run
```

The Windows installation volume is refused, including another drive letter that resolves to the same direct device. If the Windows volume cannot be verified, the scan fails closed instead of opening the selected directory. The checked device and no-reparse parent-relative directory handles bind the actual walk. The ordinary scan does not enable this inventory.

Each root is limited to 12 directory levels and 20,000 examined entries. The report distinguishes rejected names, protected folders, reparse points, inaccessible directories and entry/depth limits from a completed scoped scan. Narrow the scope to a specific data folder when a large volume reaches a limit. Categories such as backup, archive, logs, configuration and source are inferred only from names or extensions. The output contains counts, not raw names or paths. It never opens file contents, checks credentials, follows links, or scans the Windows volume.

Portable fixtures and CLI dry-run verify scope handling and aggregation. The [approved one-shot Windows job](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48531411185/job/149099489998) also passed the two-empty-file data-volume scan, Windows-volume rejection before enumeration, report validation and cleanup.

## Interactive project review

Choose **1. Quick / Full scan → 2. Full scan**. Choose the data drive or folder, then up to four non-overlapping project directories within that scope. Blank skips optional project discovery. A drive root cannot be the project. The menu previews the automatic report location beside the executable before confirmation. Discovery starts after confirmation, before unrelated collectors consume its short metadata approval window, and needs no further input.

The picker lists immediate folder names when you choose data roots. Numbers span all selected roots. A selected directory can itself appear as a choice. Enter `1,3` to select two folders on the same list, `2` to select the second folder or `+2` to browse its children and `0` to return to the previous list. English, Persian and Arabic digits work. The picker examines up to 256 entries per listing and flags partial lists. A full project path is also accepted. Browsing does not read file contents.

Project discovery examines up to 256 entries per directory, 20,000 per project and 12 levels including the project folder. It skips dot names, hidden/system entries, reparse points, protected locations and generated directories such as bin, obj and node_modules. The report shows observed eligible candidate counts and discovery coverage. **No discovered files are opened and no content rule is run by this path.** A partial candidate count is a lower bound, and unavailable coverage is not an observed zero.

For content checks, select a specific input file using `inspect-config --format json|xml|text` with redirected input, or use explicit `--data-config-folder` and `--data-config-file` selections with `--confirm-data-config-files`. The latter retains its 64-file and 100 KiB per-file limits. Content and metadata approvals are independent. Eligible inputs are assessed against the applicable format-specific rules; content findings include normalized evidence, not the original values.

## Review and verification

Use the Module 19 dashboard to distinguish metadata coverage from content findings. The fixture commands below exercise the report presentation using synthetic project review data; they do not enable automatic content reads in Full Scan.

Run from the repository root with .NET 10, Python, Node and Playwright installed. Write the synthetic HTML fixture into a disposable local directory. Use a shell that preserves redirected UTF-8 bytes.

```sh
dotnet build EMI.slnx -c Release
EMI_SCALE_RESULTS=1 dotnet run --project tests/EMI.Tests -c Release --no-build
python tests/ConsoleMenuSmoke.py dotnet src/EMI.Console/bin/Release/net10.0/emi.dll
dotnet tests/EMI.Tests/bin/Release/net10.0/EMI.Tests.dll --emit-review-html > review-fixture.html
python tests/test_report_html_policy.py --html review-fixture.html
node tests/ProjectReviewBrowserSmoke.cjs review-fixture.html
```

For native acceptance, use two disposable sibling folders on a fixed non-Windows volume. Place synthetic config and text fixtures in the selected folders. From Full Scan, select the folders and verify discovery coverage without content findings. In a separate exact-file scan, explicitly select a synthetic file and verify its analysis result. Run validate on both bundles. This native acceptance exercise is separate from the portable suite.


For a minimal regression check on an authorized disposable Windows fixture, place one synthetic `appsettings.json` containing `{"DetailedErrors":true}` in a project folder on a fixed non-system volume:

1. Select the volume and project in interactive Full Scan. The project row should report one candidate and **Not assessed by discovery**; it must not report a content result for J12. A partial count is a lower bound, while an unavailable count is not zero.
2. Run a separate exact-file scan with `--data-config-folder`, `--data-config-file` and `--confirm-data-config-files` for that same file. Expect an evaluated content result for J12, with no raw input printed in the report.
3. Validate each output bundle with `emi validate --report <report-folder>`. Record the build and results separately. The ordinary Windows package smoke and the portable 300-rule tests do not run this interactive workflow or reproduce an operator's drive.

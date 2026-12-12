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

Choose **1. Quick / Full scan → 2. Full scan**. Choose the data drive or folder, then up to four non-overlapping project directories within that scope. Blank skips all project content. A drive root cannot be the project. The menu previews the automatic report location beside the executable before confirmation. Discovery starts after confirmation and needs no further input.

The picker lists immediate folder names when you choose data roots. Numbers span all selected roots. A selected directory can itself appear as a choice. Enter `1,3` to select two folders on the same list, `2` to select the second folder or `+2` to browse its children and `0` to return to the previous list. English, Persian and Arabic digits work. The picker examines up to 256 entries per listing and flags partial lists. A full project path is also accepted. Browsing does not read file contents.

Automatic project scans check eligible visible files of at most 100 MiB (104,857,600 bytes) within the existing traversal budgets, alternating projects when several are selected. The separate explicit-file CLI retains its 64-file and 100 KiB per-file limits. Automatic project reads allocate according to actual file size and check cancellation between 64 KiB reads; parser depth, line and other analysis limits still apply. Large files can require additional parser memory. Large reports remain subject to artifact byte limits and available system resources. JSON and JSONC use the JSON parser. JSON5 uses bounded in-memory normalization for supported finite numbers, identifiers, strings, arrays, objects and comments; non-finite numbers and unsupported syntax are not silently coerced. JSON5 preserves original logical source lines for located findings and the two existing fixed JSON comment signals. Source byte columns and ambiguous locations remain unknown. No normalized document is exported. Dockerfile, Dockerfile.* and *.dockerfile names receive static stage, instruction, continuation, assignment and exec-array structural review only. Unsupported frontend syntax is partial; no Docker invocation, shell execution, image fetch or build-context access occurs. XML, CONFIG, CSPROJ, PROPS and TARGETS use a bounded XML reader. The MSBuild profile reads unconditional literal properties without executing imports, targets or expressions. TXT uses line-based rules. CONF/CNF recognize sections, assignments, brace and angle blocks as supplemental structural evidence; application-specific grammar and includes remain unresolved. INI, YAML and TOML (including bounded multiline arrays, inline tables, dotted and quoted keys, temporal literals and validated scalar syntax) have conservative structural subsets; Properties handles logical lines, escaped keys, duplicate declarations and comments. Unsupported syntax or ambiguity is reported as partial. It examines up to 256 entries per directory, 20,000 per project and 12 levels including the project folder. Directory traversal is breadth first. It skips dot names, hidden/system entries, reparse points, protected locations and bin, obj, node_modules and InspectedFiles directories. Use a smaller project scope if coverage is partial. An unavailable file has a separate status from a file with no matching criteria.

The private HTML project table includes paths, file metadata when available, investigation priorities and advice. Search by path, extension, rule or priority. Expand findings to read the reasons. Priorities assume production use and do not establish exposure. The existing per-file criterion table retains the same numbering.

InspectedFiles/manifest.json maps paths to numbered JSON finding summaries. These contain no source text or values. The report manifest records SHA-256 digests for every numbered summary, its index and the five Analysis documents. Validation checks each expected file against that manifest. Protect the manifest separately because hashes do not authenticate its origin. Keep the whole directory private and consult the verified HTML report for authoritative results. The exact-file CLI remains separate.

## Analysis documents

- `Findings.json` groups fixed evidence, recommendations and review priorities by file number.
- `RuleCoverage.json` lists applicable catalog sizes and matched IDs. Available rules do not imply successful execution.
- `Statistics.json` counts attempted files, evaluated files and priorities.
- `SkippedFiles.json` identifies attempted files without complete assessment. Excluded directories and entries beyond traversal budgets are outside this list.
- `CrossFile.json` compares recognized boolean declarations, positive Kestrel limits and recognized logging levels between appsettings.json and sibling appsettings.*.json files. It also compares selected literal declarations between web.config and sibling web.*.config files, excluding transforms, external declarations and duplicate keys. It records file numbers and known keys. Values, unresolved declarations and runtime precedence stay outside the comparison output.

## Review and verification

Use the project table to search by local path or rule, filter by extension, assessment, priority, confidence and outcome, and order by path, findings or size. When combined, priority, confidence and evidence must match the same finding. File numbers remain stable after sorting.

Run from the repository root with .NET 10, Python, Node and Playwright installed. Write the synthetic HTML fixture into a disposable local directory. Use a shell that preserves redirected UTF-8 bytes.

```sh
dotnet build EMI.slnx -c Release
EMI_SCALE_RESULTS=1 dotnet run --project tests/EMI.Tests -c Release --no-build
python tests/ConsoleMenuSmoke.py dotnet src/EMI.Console/bin/Release/net10.0/emi.dll
dotnet tests/EMI.Tests/bin/Release/net10.0/EMI.Tests.dll --emit-review-html > review-fixture.html
python tests/test_report_html_policy.py --html review-fixture.html
node tests/ProjectReviewBrowserSmoke.cjs review-fixture.html
```

For native acceptance, use two disposable sibling folders on a fixed non-Windows volume. Place synthetic appsettings.json and appsettings.Test.json with opposing DetailedErrors booleans in the first. Place a sample project with an invalid Nullable literal and an empty TXT in the second. Run the existing Windows smoke suite against the published package. From Full scan, select the two folders by number. Check report placement, numbering, the single boolean difference, the build profile warning and the empty-file status. Run validate on the resulting bundle. Repeat with a denied directory and with overlapping selections to confirm partial coverage and rejection respectively.

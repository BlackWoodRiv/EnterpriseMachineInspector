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

Choose **1. Quick / Full scan → 2. Full scan**. Choose the data drive or folder, then an optional project directory within that scope. Blank skips all project content. A drive root cannot be the project. The menu previews the automatic report location beside the executable before confirmation. Discovery starts after confirmation and needs no further input.

The picker lists immediate folder names when you choose data roots. Numbers span all selected roots. A selected directory can itself appear as a choice. Enter `2` to select the second folder or `+2` to browse its children and `0` to return to the previous list. English, Persian and Arabic digits work. The picker examines up to 256 entries per listing and flags partial lists. A full project path is also accepted. Browsing does not read file contents.

The project pass processes up to 64 visible JSON, CONFIG, XML, TXT, YAML, YML or INI files, each up to 100 KiB. YAML and INI use text rules. It examines up to 256 entries per directory, 20,000 overall and 12 levels including the project folder. Directory traversal is breadth first. It skips dot names, hidden/system entries, reparse points, protected locations and bin, obj, node_modules and InspectedFiles directories. Use a smaller project scope if coverage is partial. An unavailable file has a separate status from a file with no matching criteria.

The private HTML project table includes paths, file metadata when available, investigation priorities and advice. Search by path, extension, rule or priority. Expand findings to read the reasons. Priorities assume production use and do not establish exposure. The existing per-file criterion table retains the same numbering.

InspectedFiles/manifest.json maps paths to numbered JSON finding summaries. These contain no source text or values. They are separate from the main artifact checksum set. Keep the whole directory private and consult the verified HTML report for authoritative results. The exact-file CLI remains separate.

# Scoped data-volume metadata inventory

Use the Windows CLI to opt into recursive **metadata counts** for up to four explicitly selected fixed local data roots. A root can be a whole non-Windows drive letter or an individual folder. Overlapping roots, network paths and protected OS paths are rejected. No drive is selected automatically.

```powershell
emi scan --module 19 --data-root 'D:\' --confirm-data-metadata
emi scan --module 19 --data-root 'E:\Projects' --dry-run
```

The Windows installation volume is refused, including another drive letter that resolves to the same direct device. If the Windows volume cannot be verified, the scan fails closed instead of opening the selected directory. The checked device and no-reparse parent-relative directory handles bind the actual walk. The ordinary scan does not enable this inventory.

Each root is limited to 12 directory levels and 20,000 examined entries. The report distinguishes rejected names, protected folders, reparse points, inaccessible directories and entry/depth limits from a completed scoped scan. Narrow the scope to a specific data folder when a large volume reaches a limit. Categories such as backup, archive, logs, configuration and source are inferred only from names or extensions. The output contains counts, not raw names or paths. It never opens file contents, checks credentials, follows links, or scans the Windows volume.

Portable fixtures and CLI dry-run verify scope handling and aggregation. The [approved one-shot Windows job](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48531411185/job/149099489998) also passed the two-empty-file data-volume scan, Windows-volume rejection before enumeration, report validation and cleanup.

# IIS-directed configuration discovery plan

## Scope and implementation

1. **List drives without walking them.** Module 04 lists the drive letters and types already returned by Windows. Network, optical, and removable entries are list-only: no root readiness, capacity, volume label or directory probe is added for them. Fixed-volume metrics keep their prior scope. Volumes without drive letters are separate evidence and not implied by this list.
2. **Use explicit IIS declarations as hints.** For the root site and any child IIS application, the virtual directory mapped to `/` identifies the application's declared physical root. A secondary virtual directory such as `/assets` does not become an application root. The current matcher operates only on caller-supplied inert IIS XML, not installed IIS settings.
3. **Intersect hints with separate approval.** Require the same scope and snapshot and a live approval window. Match exact, bounded local directory declarations against a supplied mapping to approved opaque root IDs. Do not select a whole drive, a neighboring or nested path by prefix, a network/device path, variable expansion, or ambiguous declarations. Lexical matching never constitutes filesystem authorization. Before reading any native metadata, a separately authorized provider must verify the directory identity and reparse boundary; there is no default provider.
4. **Identify configuration by metadata only.** Pass only the matched opaque roots to the existing scoped configuration discovery adapter. Recognize the known `appsettings.json` variants and supported `web.config`, Java and PHP names without opening files. Preserve partial, denied, empty and ambiguous results; never export the path, the raw filename, any setting name/value, or identifiers.
5. **Keep log discovery separate.** A website root does not authorize log search, default IIS log directories, shared configuration, or archives. Discovery and consent for the declared log sources remain the responsibility of criterion 16.4; linking runtime/log windows remains criterion 11.7.

## Verification and release

- Portable fixtures use inert data, prove exact root and snapshot matching, and fail if a foreign, remote, ambiguous or traversal-like candidate is adopted.
- A future end-to-end Windows acceptance requires separate explicit approval for both the IIS declaration source and owned metadata fixture. No live scan, file-content reads, endpoint access, automatic recursion or general-purpose drive walk is authorized by this plan.
- Track DRIVE-ALL-01, IIS-CONFIG-ROOT-01 and APP-13-MARKERS-02 in [the development queue](../DEVELOPMENT-STATUS.md#parallel-implementation-queue). This does not close 12.2, 16.4 or advance the 232-criterion rubric on its own.

## Credential-handling audit (opt-in)

Report only separately supplied classifications for connection strings, user names and passwords. The adapter accepts enum categories and approved opaque source references, not values or raw configuration. A value's apparent format does not confirm hashing; a hash is reported as confirmed by supplied evidence only when a reviewed storage contract explicitly attests to it. Plaintext, encryption, external secret references, no inline credential, missing evidence and contradictions are distinct. A literal connection string does not by itself establish that it embeds a password. No file or database is opened, no credential is extracted, and no secret or hash is exported.

## Site surroundings and security/development findings

- Keep application roots and separately approved neighboring folders distinct. No drive-wide recursion, junction following, device paths, or access to outside directories follows from a site association. The supplied-evidence workflow accepts normalized in-memory evidence only. The separate opt-in CLI below requires each local folder to be explicitly listed and confirmed.
- Record approved file-family indicators (JSON, XML configuration and text) independently of a filename. Deployment, backup and logging indicators suggest a folder purpose; mixed or missing hints stay mixed or unknown. Neither a name nor an extension demonstrates a backup, a deployed runtime, or a reachable site.
- Configuration findings may summarize supplied indicators for declared connections and server references and credential handling without host names, addresses, user names, passwords, connection strings or file contents. The adapter does not extract those values.
- Keep security and software-development observations separate. A backup indicator inside an application root warrants checking web exposure and moving backups; a supplied plaintext classification warrants review of secret storage; debug logging and mixed folder roles warrant deployment review. Access denial is "not assessed." Even when signals are available, do not report the site as safe or internet-exposed without separate evidence.

## Opt-in inspection of real folders

On Windows, run `emi scan --module 11 --iis-folder "C:\Sites\Portal" --iis-neighbor "C:\Sites\PortalBackup" --confirm-iis-metadata`. Supply each folder separately; proximity to a site does not approve any other path. Use `--dry-run` without confirmation to validate the input and plan without touching the directories. The scan limits input to eight explicit local folders and 128 immediate entries per folder, rejects drive roots and network paths, and opens directories through the existing pinned, no-reparse Windows boundary. It never opens child entries, walks subfolders, reads contents, or emits raw paths or names. A bounded or inaccessible folder is identified separately from an observed empty directory. Results go to the usual offline HTML/JSON report.

This command does not query installed IIS for site roots, collect logs, or infer that a folder actually belongs to a site; the operator supplies each folder's role. It does not activate in the default scan. The [one-time Windows CI job](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48527543042/job/149086129976) verified this command against two disposable folders and two empty files, standard report integrity and cleanup. It did not open fixture contents or inspect installed IIS.

### Optional non-sensitive content checks

Add `--confirm-iis-config-content` alongside `--confirm-iis-metadata` to opt into two exact filenames in each approved **application root**: `web.config` and `appsettings.json`. This is off by default and does not apply to neighbor folders. The bounded reader accepts at most 32 KiB per file through a pinned, no-reparse parent-relative handle and rejects files with multiple hard links. It reports only the root-level ASP.NET compilation Debug declaration and the recognized default logging level. Unknown, unsupported, denied, external, malformed, and unobserved evidence are not treated as secure or disabled. It never follows external declarations, parses arbitrary JSON or text files as settings, or extracts connection strings, credentials, addresses, raw values, or excerpts. The [one-time Windows CI job](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48528228111/job/149088515483) verified both non-sensitive declarations, report integrity and cleanup using two synthetic files. It did not inspect installed IIS or live folders.

### Automatically select from an approved folder list

Add `--iis-topology-stdin` and pipe a sanitized UTF-8 IIS topology export into the same command. Each `--iis-folder` is an explicit candidate, not an instruction to scan it if the supplied declaration does not match. Only approved application roots declared for the virtual directory mapped to `/` are scanned; secondary virtual directories, ambiguous declarations, and foreign paths do not add coverage or permission. Explicit neighbor folders are inspected only when at least one approved application root matches. No match means no directory reads. `--dry-run` returns only selection counts and never inspects the filesystem. Input is capped at 128 KiB and no XML or path is echoed. This mode does not fetch or open installed IIS configuration, treat the export as current, or follow shared configuration.

### Classify nearby folders without scanning the drive

Use `--iis-peer-parent "C:\Sites"` alongside an approved direct child such as `--iis-folder "C:\Sites\Portal"`. This separately approved parent lists only immediate subdirectories, ignores sibling files, and never opens or recursively enters a sibling. To inspect immediate file metadata in a particular sibling, explicitly add it with `--iis-neighbor`. Drive roots, ancestors further up, and network paths are not eligible. When an XML hint is supplied, the parent is eligible only for a matching application root.

The report shows counts of inferred purposes such as backup, archive, logs, configuration, source, deployment, tests, static assets and unknown. Folder-name conventions and file extensions are hints, not proof of content or runtime behavior. These classifications never expose raw names or read file contents; the separate config-content mode is unchanged and remains application-root-only.

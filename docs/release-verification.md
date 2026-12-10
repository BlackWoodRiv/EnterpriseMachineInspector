# Release verification

This checklist tracks P15 of the [master plan](../EMI-MASTER-PLAN-v1.0.0.md). A green smoke run proves only the scenarios exercised on that runner and commit; it is not a platform support or release claim. See [development status](../DEVELOPMENT-STATUS.md) for active work.

## Current development evidence

Use the [generated rubric](project-status.md) for live implementation counts and the [70-task queue](remaining-criteria-wave-70.md) for the remaining criteria. Verify the queue with `python3 tools/validate_wave70_criteria.py`; a green audit reconciles references, not candidate readiness. The public [Roadmap and Status Wiki page](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/wiki/Roadmap-and-Status) points to the canonical rubric and development ledger.

| Evidence | Verified scope | Still required for a release |
| --- | --- | --- |
| [Windows Server 2022 smoke](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48417926468/job/148710990181), source `c9368048` | Hosted win-x64 smoke on the exact development commit. | Candidate-specific execution, standard/elevated/denied access, additional Windows editions and architecture decisions. |
| [Offline Chromium navigation](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48412617667/job/148692028591), source `e7335ee2` | First keyboard stop in expanded module details; synthetic report, with and without JavaScript. | Candidate-generated visual review and desktop Excel, neither implied by hosted Chromium. |
| [Supported-schema console integrity](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48418477376), source `7a23b576` | Rejects same-size corruption, unsupported schemas and a report identity that conflicts with its manifest. | Candidate artifact authenticity and signing are separate; no schema migration is approved by this check. |
| [Combined collector report fixture](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/10f6c851c44b8a3ee4b93d3605363c9f4a30a635) | Standard HTML/JSON preserves independent successes, partial coverage, access denial and unsupported modules using supplied evidence only. | Native production-like acceptance and scope authorization are not provided by a portable fixture. |

**Scoped IIS native fixture:** On [APP-11E](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/d1d4eee2bfeb6924ec1810e228804d6c8b177a2a), the [approved one-time Windows job](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48422488892/job/148727219627) observed the installed IIS role and resolved a synthetic site's inherited startup setting through the explicitly supplied alternative configuration. The normalized report passed integrity validation, the configuration hash was unchanged during the read, and the synthetic directory was removed. This does not establish a general native collector, shared configuration, real site or log coverage, or candidate acceptance. The one-time approval has been used.

**Current reporting and scope evidence (2026-12-10):** The [CI checkpoint](ci-workflow-audit.md#current-development-checkpoint) records the exact configuration-findings retest. The [metadata fixture](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48527543042/job/149086129976), [content fixture](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48528228111/job/149088515483), and [isolated Windows job](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48531411185/job/149099489998) are independent, scoped Windows results. None covers installed-site discovery, production data volumes, or candidate acceptance. Their one-time CI approvals are consumed.

Keep REL-01–REL-06 open until their own exact evidence is recorded. Do not use implementation percentage or hosted fixture evidence as an approval to sign, publish, or accept a candidate.

| Gate | Evidence to record | Current evidence |
| --- | --- | --- |
| REL-01: Windows compatibility and privileges | Build and edition, architecture, standard/elevated/denied access, package execution, report validation and ACLs. List skipped or conditional checks. | [Windows Server 2022 smoke](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48109124909) passed on `fbfb4af`; it does not close the matrix below. |
| REL-02: Performance | Record the fixture, machine and scan profile, duration, peak memory and I/O; compare against the plan and document exceptions. | Open; no representative benchmark is claimed here. |
| REL-03: Security review | Record sign-off or blockers for access scope, least privilege, output protection, sensitive-data handling and offline behavior. | Open; smoke ACL checks alone do not close this gate. |
| REL-04: Release documentation | Publish prerequisites, commands, exit codes, verified platform support and known limitations with the candidate. | This checklist and the [command guide](../README.md) are starting points; candidate-specific review remains open. |
| REL-05: Packaging, signing and SBOM | Attach candidate artifact hashes, dependency and license inventory, and signing or documented signing status. | Self-contained Windows x64 publishing is exercised by CI; candidate SBOM and signing evidence remain open. |
| REL-06: Acceptance | Record the exact candidate SHA and artifact, representative operator scenarios, unresolved limitations and owner acceptance. | Open. |

## Windows evidence matrix

| Target | Plan classification | Evidence here |
| --- | --- | --- |
| Windows 11 x64 (supported builds) | Primary | Clean-system and privilege coverage open. |
| Windows Server 2025 x64 | Primary | Clean-system and privilege coverage open. |
| Windows Server 2022 x64 | Primary | Hosted runner smoke above; clean-system and full privilege coverage open. |
| Windows Server 2019 x64 | Secondary | Verify runtime/API compatibility and lifecycle before claiming support. |
| Windows Server 2016 and Windows 10 | Conditional | Verify runtime compatibility and OS lifecycle for the exact edition and build before claiming support. |

## Record a verification run

On a disposable Windows machine with no production data, run the checked-in [smoke suite](../tests/WindowsSmoke.ps1) against a self-contained package built from the candidate SHA:

```powershell
dotnet publish src/EMI.Console -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:DebugType=none -o artifacts/win-x64
./tests/WindowsSmoke.ps1 -Executable ./artifacts/win-x64/emi.exe
```

Record the SHA, OS build, account privilege, scenario, outcome, and job link or sanitized evidence. Keep unrun cases distinct from failures and never attach machine reports with sensitive data. Use the README's exit-code contract: a scan can return 1 for partial coverage and still produce a report. A passing smoke test is not a substitute for the wider matrix or owner acceptance.

## Bind acceptance to the exact build

Use the [version and binary hash commands](report-visual-acceptance.md#identify-the-executable-build)
before starting candidate acceptance. A matching friendly version is not
enough to identify two executables. Use a freshly generated bundle; a saved
HTML report does not change just because its executable was replaced.

| Evidence | What it establishes | What it cannot establish |
| --- | --- | --- |
| Candidate checkout commit plus SHA-256 of the tested executable | Which checkout and file the recorded test was bound to. | Publisher authenticity, valid signature, or equality to a differently hashed executable. |
| `version --json` with a reported source commit | The executable's build metadata can be checked against the checkout. | A short or missing commit does not by itself establish the source. For an archive build, retain the exact checkout and binary hash independently or mark source identity unconfirmed. |
| Fresh report and successful integrity review | The current executable wrote the supplied bundle, when observed directly, and artifacts still match the bundle manifest. | No retroactive validation of an older HTML file, and no implication of release acceptance. |
| [Hosted Windows workbook isolation check](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48244458388) | The tested self-contained package verified its opt-in export without altering source scan ID or report bytes. | Desktop Excel compatibility, wider Windows support, or approval of a public release. |

A changed artifact hash requires separate evidence for that artifact. Keep
results that are missing, unconfirmed, failed, or blocked distinct from a pass.

## Report delivery evidence

The following runs cover exact development commits, not a released candidate.
Re-run the relevant checks on a candidate before recording acceptance.

| Scenario | Source commit and test | Limits |
| --- | --- | --- |
| Offline module navigation | `fb07194`, [Chromium browser run](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48231983637) | Tests initially closed module details, keyboard and pointer navigation, and the report without JavaScript, using synthetic data. |
| Large observation tables | `c72f232`, [Chromium browser run](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48233282009) | Tests responsive pagination, full in-module search, print and no-script access on synthetic data. Browser print is not an independently generated PDF. |
| Windows package and report | `4521822`, [hosted Windows smoke run](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48236935747) | Publishes and exercises a self-contained win-x64 binary and validates the fresh report. Not coverage of every Windows edition or privilege level. |
| XLSX and complementary exports | `4521822`, [Windows and Linux review fixtures](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48236935659) | Automated synthetic outputs cover workbook structure, bundle validation and report compatibility. Desktop Excel open, display and usability remain **not run**. |

When desktop Excel is available, open a **synthetic** workbook from the actual
candidate package. Record the package SHA, Excel version, whether Excel repaired
the file, worksheet and header readability, and display of blank or missing
values. Check that long identifiers/integers are not rounded or made into
formulas, and that aggregate export does not expose detailed evidence by
default. Attach only sanitized test evidence; do not attach operator reports.

## Scoped module evidence

The [hosted Windows smoke run on commit `283c742`](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48239702779) exercises these exact slices. The menu records Windows validation separately from delivery criteria.

| Module | Confirmed scope | Still open |
| --- | --- | --- |
| 03 Hardware | Process page-size field agrees with the Windows runner. | Full device inventory and support matrix. |
| 04 Storage | Fixed system volume GUID shape and available bytes; enumeration limits and denial are tested separately in portable fixtures. | Physical disks, partitions, mount-only volumes, wider access cases. |
| 09 Services | Observed process hosting of the known EventLog service agrees with the runner's SCM status. | Broader ownership, service behavior and access scopes. |
| 17 Certificates | One machine-store certificate's public declared Basic Constraints agree with the platform decoder. | Trust, revocation and binding coverage; no private key access. |

The [mixed-disclosure print check](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48239535311) and [40-module keyboard check](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48239702728) also passed in hosted Chromium. They are browser evidence, not release acceptance or Desktop Excel evidence.

## Module development wave verification

| Area | Confirmed evidence | Unverified scope |
| --- | --- | --- |
| SDK installer registrations | [Hosted win-x64 smoke](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48246687815) compared typed registration evidence and reported one present installer-key scope while preserving absent scopes. | On-disk and unregistered SDKs; every architecture/install method. |
| CPU topology and caches | [Hosted Windows package and portable tests](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48248881949) passed after the topology and cache changes. The portable tests exercise both pointer layouts and invalid evidence. | Independent comparison of all newly reported topology/cache values with Windows on representative hardware. |
| Fixed-volume metadata | [Hosted package smoke and portable tests](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48249427242) passed after the volume capability changes. | Exact independent verification of the new file-system flags for every supported volume and access scope. |
| Installed software dates | [Hosted package smoke and portable tests](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48249843336) passed after bounded registry date collection. | Independent native date comparisons across installer types; a declaration is not the first install timestamp. |
| Certificate and process coverage | [Certificate CI](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48249595895) and [process CI](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48250469996) passed package and portable checks. | Broader runtime coverage, trust/revocation assessment, and process CPU utilization. |

The module ledger change passed 1080 portable assertions and the Linux
interactive-console smoke. Neither that evidence nor hosted package success
establishes the wider Windows edition/privilege matrix, workbook handling in
Desktop Excel, signed artifacts, or release acceptance.

## CLI startup timing

Use [the startup timing harness](../tests/MeasureReleaseStartup.py) with Python 3.9 or later and the trusted candidate binary:

```powershell
python tests/MeasureReleaseStartup.py --executable ./artifacts/win-x64/emi.exe --repeats 10
```

Record the JSON alongside the candidate SHA, OS build, hardware and runner conditions. It measures elapsed process time for the module catalog and quick planning, not live scans, peak memory, or I/O. It does not retain child output. Report the sample count, median, and nearest-rank p95; a short run does not establish a performance SLA.

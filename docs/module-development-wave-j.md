# Wave J: 40-task direct development queue

This queue turns 40 remaining Wave H targets into concrete next deliverables. J01–J40 are planning labels, not another 40 rubric criteria. Keep the Wave H task ID for an unclaimed target; use a distinct continuation ID for an existing partial. Never count the same criterion twice.

The owner may work in parallel with another contributor. Re-fetch main and recheck paths before each reservation. Reserve one implementation task at a time in DEVELOPMENT-STATUS.md, verify it, publish its result, and release the owned paths before the next. If already claimed, leave the shared queue entry visible and choose the next ready independent item. Planning does not grant fixture, host, or data access.

**Direct owner:** Jarvis. J02, J04–J10 and J18 now point to independent scopes where parallel work already claimed the original task. Codex work is not counted as direct delivery. J01–J10 each delivered an initial portable slice; none of those whole rubric targets is complete.

**Selection baseline:** 20 ready to begin an authorized slice, 10 dependent, 10 explicitly gated. A ready portable slice is not evidence that native coverage or the full criterion is complete.

| Queue | Canonical target | Start | Next deliverable | Acceptance and scope |
| --- | --- | --- | --- | --- |
| J01 | `MOD-H60` | Portable partial | Separate observed clock status and last successful sync from configuration. | [Verified synthetic slice](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/ea1499572bcfe0ff470140de934ca526817d5321); native status provider remains open. |
| J02 | `MOD-H38` | Portable partial | Project existing bounded process counter deltas into normalized report evidence. | [Verified synthetic JSON and HTML slice](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/5db346bed03c4cbd30928f816fc690dff9ceff4c); live provider remains open. |
| J03 | `MOD-H36` | Portable partial | Separate service dependencies, triggers and ordered recovery declarations. | [Verified synthetic slice](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/dc6003c74fd5dcc4187f51b79062688f7e308258); native SCM coverage remains open. |
| J04 | `MOD-H07` | Portable partial | Count records in an explicitly supplied NCSA Common Log Format segment. | [7 focused NCSA checks](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/cd8612db598079a38d7f840313c68cbfab293e4d); no raw payload or source reads. |
| J05 | `MOD-H25` | Portable partial | Project existing backup schedule and history observations into normalized report blocks. | [10 focused JSON and HTML checks](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/8cc5502cb3ca60806475a7a02a6e08a7ac32efd3); native pending. |
| J06 | `MOD-H12` | Portable partial | Carry denied, capped and completed event-window evidence into standard report observations. | [10 focused JSON and HTML checks](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/d0aa29ce37e2ca7f1a7d2624728727c00f8d0b02); no raw events or production source. |
| J07 | `MOD-H58` | Portable partial | Compare explicitly supplied firewall policy flags without exposing configuration values. | [9 focused drift checks](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/f4d735a176c612a2d62c264b4337ed28848b0a58); no live policy access. |
| J08 | `MOD-H59` | Portable partial | Classify supplied licensing and activation metadata as restricted report evidence. | [4 licensing report checks](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/933170170ed54bb2357d30e1ab0323448c946993); [Windows smoke](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48353226649/job/148479213582) passed; no actual activation provider. |
| J09 | `MOD-H03` | Portable partial | Project scoped IIS pool configuration and sampled worker/runtime evidence separately. | [9 IIS JSON and HTML checks](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/ae351a8a893f2e9a0af745778b0b359b973908ec); activation and live provider untested. |
| J10 | `MOD-H09` | Portable partial | Project bounded diagnostic counts and recorded consent outcomes in a restricted aggregate contract. | [9 diagnostic JSON and HTML checks](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/bd2e2ea3ff56288d66e4d48f773cf646a3b829b3); no protected production audit sink or raw payloads. |
| J11 | `MOD-H47` | Ready | Separate normalized security-provider version, signature date and age. | Explicit unsupported and stale states; no remediation, live scan or policy change. |
| J12 | `MOD-H33` | Ready | Model bounded supplied interface/route associations with evidence provenance. | Do not probe or generate traffic; missing tables cannot be treated as absent routes. |
| J13 | `MOD-H34` | Ready | Map existing approved read-only firewall profile evidence into normalized outputs. | No policy or rules modifications; incomplete provenance is explicit. |
| J14 | `MOD-H44` | Ready | Preserve distinct public certificate-store associations for the same certificate. | Start with synthetic or already authorized fixture only; no private key reads or store mutation. |
| J15 | `MOD-H45` | Ready | Model a bounded scheduled-task folder tree over synthetic identifiers. | Preserve hidden/denied/unknown; defer any new fixture access or task creation. |
| J16 | `MOD-H29` | Ready | Join supplied optional Windows feature, role, runtime and regional evidence. | Each source independently reports coverage and no setting changes occur. |
| J17 | `MOD-H24` | Ready | Connect existing backup software/service matcher to normalized evidence output. | Distinguish unavailable, unclassified and observed absence; no provider execution. |
| J18 | `MOD-H27` | Ready | Project the existing recorded-restore model into normalized backup-report evidence. | Supplied synthetic normalized records only; retain timestamp, provenance and independent file-presence evidence, and never perform a restore. |
| J19 | `MOD-H56` | Ready | Consolidate defensive offline advisory version-range coverage for supplied cases. | No scanning, reproduction or exploitation; unsupported version schemes remain unknown. |
| J20 | `MOD-H30` | Ready | Add the CPU topology and clock slice not covered by the H30 memory delivery. | Ranges use explicit units and source provenance; conflicting or missing evidence stays unknown. |
| J21 | `MOD-H05` | Depends | Join bounded IIS topology with approved log-source windows. | H06 plus verified topology/runtime scope; do not request a site or infer causality. |
| J22 | `MOD-H08` | Depends | Correlate authorized application-log windows from normalized evidence. | H06 and verified parser scope; distinct missing evidence, duplicate windows and overlap. |
| J23 | `MOD-H22` | Depends | Resolve supplied, already approved opaque local identity references. | H20 and authorized offline fixture; no directory or network lookup. |
| J24 | `MOD-H23` | Depends | Summarize supplied synthetic ACL evaluation evidence conservatively. | H21/H22 and explicit supported cases; no access decisions, changes or claims of native parity. |
| J25 | `MOD-H26` | Depends | Summarize authorized backup-file size, age and availability evidence. | H15 or equivalent approved path; no file contents, restore or upload. |
| J26 | `MOD-H39` | Depends | Normalize declared application-root evidence and preserve more than one app per root. | H15 or equivalent approved scope; no traversal or executable loading. |
| J27 | `MOD-H46` | Depends | Join supplied startup metadata with authorized application/service/task identities. | Wait for normalized producers; no path expansion or execution. |
| J28 | `MOD-H49` | Depends | Model supplied share permissions separately from NTFS evidence. | Requires local fixture scope; no remote crawl or combining incompatible ACLs. |
| J29 | `MOD-H55` | Depends | Join supplied app, process, host and configuration relationship evidence. | H35/H39/H40 outputs; distinguish inferred, contradictory and unknown edges. |
| J30 | `MOD-H57` | Depends | Correlate bounded Event Log trend evidence with authorized service-health inputs. | Requires service evidence provenance; unknown is not healthy and correlation is not causation. |
| J31 | `MOD-H01` | Gated | Complete an explicitly scoped adapter for installed IIS and effective local configuration. | MOD-G11 verified scope; no real/active website or remote configuration without separate approval. |
| J32 | `MOD-H04` | Gated | Compare declared and effective IIS configuration in separately approved fixtures. | MOD-G49 evidence; separate local/shared roots and do not claim remote access. |
| J33 | `MOD-H06` | Gated | Integrate source-specific consent for configured, framework and rolled log sources. | Wait for MOD-G16 and APP-16K handoff; no real log reads or overlapping paths. |
| J34 | `MOD-H10` | Gated | Integrate an explicitly approved Windows Application channel reader. | Requires separate owner approval; temporary synthetic channel approval does not cover it. |
| J35 | `MOD-H14` | Gated | Verify execution under standard, elevated and service-account identities. | MOD-G01 approved environment matrix only; no auto-elevation or user-host operations. |
| J36 | `MOD-H15` | Gated | Connect trusted per-operation filesystem consent to bounded traversal. | MOD-G19 and FS-19G ownership disposition; no out-of-scope paths or file reads. |
| J37 | `MOD-H16` | Gated | Verify read-only WSL distribution metadata in an already prepared environment. | MOD-G28; no download, distro startup or machine changes. |
| J38 | `MOD-H18` | Gated | Verify hardware evidence coverage against representative approved devices. | MOD-G43; missing hardware remains unknown and no new system access is assumed. |
| J39 | `MOD-H31` | Gated | Verify physical storage-to-partition associations on an approved representative fixture. | No writes or virtual-device misclassification; disposition remains explicit. |
| J40 | `MOD-H42` | Gated | Verify read-only catalog adapters for approved disposable database engines. | Pinned engine matrix and access approval are prerequisites; no production DB or credentials. |

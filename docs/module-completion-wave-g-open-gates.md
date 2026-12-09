# Wave G remaining acceptance gates

Checkpoint: 2026-12-09 UTC. The queue is **111 of 120 delivered** (51 of 60 in Wave G), with **9 Wave G packages open**. The official rubric is separate: **115 of 232** at [the published project status](project-status.md). This page does not authorize new reads, elevate privileges, open production paths, or credit criteria.

## Shared fixtures that would unblock multiple packages

| Packages | Required evidence or decision | What does not satisfy the gate |
| --- | --- | --- |
| MOD-G01 | In a disposable Windows environment, evidence from standard, elevated and service-account contexts; confirm no automatic elevation and each explicitly scoped denial. | One default hosted-runner token or a portable mock. |
| MOD-G11 and MOD-G49 | Use the verified local disposable fixture as a baseline. Still needed: EMI integration, effective/shared configuration and independently observed behavior within an approved disposable scope. | More normalized fixture tests, enabling IIS on someone's PC, or reading real site configurations. |
| MOD-G16 | An explicitly approved fixture containing synthetic configured, framework and rolled sources, with source scope and existing APP-16K ownership reconciled. | Opening real application logs or claiming discovery from the already verified lock/deny test. |
| MOD-G19 | Verified disposition of active FS-19G ownership and a coordinated end-to-end approval/budget fixture. | Repeating directory boundary checks or taking over an active reservation. |
| MOD-G28 | An already provisioned disposable Windows host with an explicitly approved WSL installation and a test that verifies read-only metadata without starting a distribution. | Installing/enabling WSL or starting a distribution as a side effect. |
| MOD-G43 | Representative Windows fixtures for GPU, display, battery, sensors and TPM; record absent or unsupported device cases separately. | A single virtual CI machine with no representative devices. |

## Format decisions

| Package | Required decision | Current safe behavior |
| --- | --- | --- |
| MOD-G39 | Name a supported prior schema, provide representative artifacts, and approve a migration to a pinned target schema with an explicit compatibility contract. | Only `summary-0.1.0.schema.json` is tracked; there is no verified earlier input contract. Continue rejecting unknown schemas. |
| MOD-G53 | Confirm the exact CycloneDX schema revision and approve the bounded package, license and relationship payload contract before native export and validation. | The master plan specifies CycloneDX JSON; [a bounded 1.6 proposal](sbom-approval-proposal.md) is available, not an approved exporter or SBOM. |

## Evidence already delivered, not a reason to double-count

- [Hosted Event Log job 148362141945](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48320712808/job/148362141945) verified the half-open UTC window, level exclusion, native access denial, unchanged records, restored permissions and removal of the synthetic channel. This closes MOD-G56 and criterion 18.5 only; no real Application channel reader is verified.

- [Hosted EMI analysis run 48318888833](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48318888833/job/148355670992) fed bounded counts and binary flags from the same disposable fixture into EMI's local configuration, declared SNI, virtual-directory and expected-log-window analyzers. Both the analyzer and the unchanged-file checks passed. This is a fixture entry point, not native product discovery or effective shared configuration.

- [Hosted IIS and synthetic W3C run 48316051940](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48316051940/job/148345612567) verified the installed IIS role and read an inert, isolated applicationHost.config with a synthetic site, pool, two virtual directories, a declared SNI binding and log settings. The synthetic W3C and configuration hashes were unchanged. This no longer needs a fixture for that local scope, but it does not verify active/shared configuration, effective TLS, a native EMI provider, or application-log source discovery. The failed first run remains historical; the successful rerun compared the native enum.

- [Hosted Startup boundary run 48312410688](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48312410688) verified independently approved synthetic CurrentUser and Machine scopes with no execution or contents read. The related criterion is credited.
- [Share metadata scope](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/c9cfd64f57043331c0fef2379e636f71073cb831) supports explicit per-field scope in portable fixtures. Real Windows share path and description reads remain unverified; this task increment does not close the native criterion.

- [Hosted Windows boundary run 48310274053](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48310274053) verified the empty-file lock/deny boundary, passive firewall policy before/after, and safe owner/group observation in a disposable fixture. Unsupported format and retention coverage were normalized fixture inputs. The ownership fixture does not establish a production approved-path adapter or SID resolution.
- Remaining implementation, native verification, signing, Desktop Excel and operator acceptance are distinct. See the [Wave G audit](module-completion-wave-g-audit.md), [development queue](../DEVELOPMENT-STATUS.md), and [release gates](release-verification.md).

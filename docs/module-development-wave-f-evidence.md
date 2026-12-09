# Wave F delivery and release-evidence reconciliation

The first sixty tasks are accounted for: 30 [implementation and verification tasks](module-development-wave-f.md), including this closure, and 30 [source reviews](module-development-wave-f-reviews.md). Their exact task IDs were reconciled with the verified rows in [development status](../DEVELOPMENT-STATUS.md) at the head reserved for this closure. The reports below resolve earlier “CI pending” notes for their exact test commits, not all environments.

| Task | Exact hosted run | Verified scope |
|---|---:|---|
| WIN-02F | [48270442809](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48270442809) | Runtime build and OS bit width against hosted CIM. |
| WIN-03O | [48272393925](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48272393925) | Legacy cache comparison represented four of four logical processors on the single-group fixture. |
| WIN-03P | [48271068073](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48271068073) | Exact installed-minus-usable RAM calculation from the coherent sample. |
| WIN-09K | [48275091023](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48275091023) | Automatic service delay coverage on 61 sampled automatic services. |
| WIN-09L | [48275518374](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48275518374) | PID evidence categories matched 239 sampled service rows. |
| WIN-10G | [48275933103](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48275933103) | Thread-count evidence matched 140 sampled process rows. |
| WIN-17M | [48276971113](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48276971113) | Selected public certificate duration and root-store version count partition. |
| WIN-31I | [48279992539](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48279992539) | SDK registration majors on one readable installer scope; not on-disk verification. |
| WIN-38H | [48280448111](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48280448111) | Signed offset in seconds/minutes; hosted Windows fixture used UTC, not live sync. |
| REPORT-31AK | [48281476978](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48281476978) | Chromium keyboard-only escape from an empty module filter. |
| REPORT-31AL | [48282512926](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48282512926) | Chromium initial closed disclosures and visible keyboard focus. |

Portable evidence: the latest integrated tests in this wave recorded **1,200 .NET assertions, 88 Python tests**, and standalone CLI checks for identical verified snapshots and workbook typing. [REPORT-37I](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/b1075341fcefc707f87de26ac6aa119016bcfb2c) verified a LibreOffice headless open/save/reopen of a synthetic export and an independent OOXML read; that is not Desktop Excel acceptance. Source reviews recorded specific test proposals and did not purport to execute unrun checks.

[Direct IIS and application-log handoff](iis-log-handoff.md) carries independent synthetic work. No live IIS or log acceptance was promoted, and these partial criteria were not credited twice. The official module ledger remains **96/232 (41.4%)** at this point, independently regenerated in REVIEW-F29; wave completion does not change module %, release %, or evidence grade automatically.

Full Windows/privilege coverage, a disposable IIS/authorized log fixture, Desktop Excel, candidate signing/SBOM, and operator acceptance remain open. No release was published. The next 60 tasks are recorded in [module completion wave G](module-completion-wave-g.md); confirm scope and ownership before claiming an item.

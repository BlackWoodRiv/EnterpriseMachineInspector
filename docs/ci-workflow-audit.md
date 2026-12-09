# GitHub Actions workflow audit

Observed 2026-12-09 UTC, after the [module validation wave](module-validation-wave.md). The audit covers the four active Actions workflows and all **75** exposed workflow runs with conclusion `failure` at collection time, across push and pull-request events, not canceled or skipped runs. Grouping by actual failing job and log signature avoids treating inherited failures as new defects.

| Workflow | Failed runs in audit | Latest completed applicable main run checked |
| --- | ---: | --- |
| EMI CI | 66 | [48267027474](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48267027474): portable and Windows smoke passed |
| Release tools | 8 | [48262696016](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48262696016): Windows and Linux standard-library tests passed |
| EMI offline report dashboard | 1 | [48266872701](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48266872701): hosted Chromium passed |
| EMI report review checks | 0 | [48266872612](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48266872612): Windows and Linux review fixtures passed |

A docs-only commit does not trigger every path-filtered workflow; the successful runs in the table are the applicable run for each workflow, not necessarily the same SHA.

## Failure groups and verified dispositions

| Count | Failure or evidence limit | Disposition |
| ---: | --- | --- |
| 33 | Early Windows smoke runs exposed only exit code 1. In those revisions the script could propagate an expected nonzero CLI exit; the logs don't identify an independent assertion failure for each old run. | Separate the script's result from expected negative checks: [48109124909](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48109124909). |
| 11 | Fixed-drive discovery assertion also tested newer capability observations with different provenance. This includes the APP-13D branch push and pull-request runs. | Scope the assertion to the three drive discovery observations: [48252724796](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48252724796). APP-13D's integrated run therefore passes independently: [48257513902](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48257513902). |
| 7 | Service hosting assertion assumed configured registry type matched observed service-controller state. | Compare observed SCM state and preserve unrecognized types: [48233497571](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48233497571). |
| 6 | SDK fixture contained malformed PowerShell syntax. | Restore the intended syntax without relaxing the registry validation: [48246687815](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48246687815). |
| 9 | Internal drift aggregates unintentionally extended the public summary-only comparison JSON and the exact Windows allowlist rejected it. | Project only the original public fields and retain the original Windows test: [48263144130](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48263144130). |
| 7 | Windows-specific CRLF differences affected exact diagnostic-line assertions in release tools. | Compare logical lines without weakening the message checks; full Windows and Linux release suite passed in [48262696016](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48262696016). |
| 1 | Release checksum verification on Windows returned a generic error instead of identifying same-size changed bytes. | Separate path identity from handle-timestamp stability without relaxing content integrity. The full hosted suite passed in [48262696016](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48262696016). |
| 1 | Chromium smoke did not observe the expected skip-link fragment on keyboard navigation. | Later keyboard navigation and offline browser checks passed, including [48264370718](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48264370718). |

No active recurrence was found on the latest completed applicable runs above. Existing failures on historical SHAs remain visible; rerunning old code is not required to demonstrate a fix on current main. These tests do not stand in for operator acceptance, all target Windows editions, a desktop Excel run, or production deployment.

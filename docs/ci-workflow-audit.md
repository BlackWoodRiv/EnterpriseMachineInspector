# GitHub Actions workflow audit

Observed 2026-12-09 UTC, after the [module validation wave](module-validation-wave.md). The historical failure audit covers the four development workflows selected for that snapshot and all **75** exposed workflow runs with conclusion `failure` at collection time, across push and pull-request events, not canceled or skipped runs. Grouping by actual failing job and log signature avoids treating inherited failures as new defects.

| Workflow | Failed runs in audit | Latest completed applicable main run checked |
| --- | ---: | --- |
| EMI CI | 66 | [48267027474](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48267027474): portable and Windows smoke passed |
| Release tools | 8 | [48262696016](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48262696016): Windows and Linux standard-library tests passed |
| EMI offline report dashboard | 1 | [48266872701](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48266872701): hosted Chromium passed |
| EMI report review checks | 0 | [48266872612](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48266872612): Windows and Linux review fixtures passed |

A docs-only commit does not trigger every path-filtered workflow; the successful runs in the table are the applicable run for each workflow, not necessarily the same SHA.

## Current development checkpoint

Observed 2026-12-10 UTC. These exact development results do not alter the historical failure totals below or authorize release.

| Check | Exact evidence | What it establishes |
| --- | --- | --- |
| Standard EMI CI | [48534665504](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48534665504), passed, source [b4e23006](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/b4e23006127d09ac4e5dab37a38d9363757b6f81) | Hosted pipeline for the named source, not a release candidate or supported-edition claim. |
| Offline configuration findings | The original [Chromium failure](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48533904848/job/149108082141) timed out finding the category control. The corrected accessible names and browser locators are in [b4e23006](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/b4e23006127d09ac4e5dab37a38d9363757b6f81); retest [48534665438](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48534665438), passed. | Filter behavior is tested on synthetic offline input; no live settings or logs are assessed. The [earlier green configuration-inference dashboard](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48532133341) predates the new filter. |
| Report review | [48534665265](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48534665265), passed, same source | Hosted Windows and Linux review fixtures; no desktop Excel or release acceptance. |
| IIS folder and content scopes | [metadata fixture](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48527543042/job/149086129976); [content fixture](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48528228111/job/149088515483) | Two separate one-time hosted checks; no installed-site discovery, actual application data, or TLS probes. |
| Non-Windows data volume | [isolated Windows job](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48531411185/job/149099489998) | Two empty files on an isolated volume, Windows-volume rejection before enumeration, and verified cleanup. No contents were opened. |

## Exact development evidence at 22:28 UTC

These are checked jobs for named development commits on 2026-12-09, not a result for the latest artifact or an approved release candidate. The historical failure counts above are unchanged.

| Verified job | Exact source | Tested scope and limits |
| --- | --- | --- |
| [Portable checks](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48420037402/job/148718475096) | [APP-11D](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/b83071b631d68ef35c69a37f4cbd330b98ff8878) | Portable suite and synthetic IIS topology/runtime and aggregate log evidence; no native IIS or log discovery. |
| [Windows smoke](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48420037402/job/148718474428) | Same APP-11D development commit | Generic hosted Windows Server 2022 win-x64 package; native IIS fixture was not part of this job. |
| [Offline Chromium](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48420037526/job/148718474709) | Same APP-11D development commit | Offline synthetic dashboard; no live application or desktop Excel. |
| [Windows report review](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48420037464/job/148718474744) and [Linux report review](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48420037464/job/148718475434) | Same APP-11D development commit | Report review fixtures on both runners; not operator acceptance. |
| [Windows release tools](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48418477323/job/148712938062) and [Linux release tools](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48418477323/job/148712937419) | [QA-W70-67B](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/7a23b5769e608b808da1aae16bda9a0d3701cfab) | Synthetic tooling checks on a different commit; no trusted candidate, signing, or publishing. |

The separate restricted IIS, Event Log, and backup workflows are not generic Windows smoke. Their [bounded historical results](module-completion-wave-g-open-gates.md#evidence-already-delivered-not-a-reason-to-double-count) do not carry forward to a different commit or authorize a new run.

**Not verified for any final candidate here:** a fresh candidate hash and provenance record, broader Windows editions/privileges, ARM64 runtime, desktop Excel, and formal acceptance. Track them separately in the [release checklist](release-verification.md#current-development-evidence). See [wave prerequisites](remaining-criteria-wave-70.md) for what still blocks module criteria.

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

# Follow-up wave: 30 maintenance and verification tasks

This wave follows REPORT-31Y, the closed-details and module-navigator update.
The rows below are selected work, not reported completion. [Development status](../DEVELOPMENT-STATUS.md)
remains the source for active reservations, delivered evidence and blocked work.
Review the current main branch and avoid duplicating work other contributors
land after this list is written.

| Order | Task | Deliverable | Scope or prerequisite |
| --- | --- | --- | --- |
| 1 | WIN-03E | Observe the Windows process page size in hardware inventory | Read-only runtime metadata; Windows smoke remains separate |
| 2 | WIN-09D | Report whether SCM service observations run in a shared or dedicated process | Existing SCM observation and synthetic flags; no accounts or command line |
| 3 | WIN-17E | Report declared Basic Constraints in machine-store certificates | Public certificate extension metadata only |
| 4 | CORE-02H | Summarize in-memory consent audit decisions without approval or scope identifiers | Only normalized sanitized audit outcomes |
| 5 | REPORT-36F | Assess coverage state changes between two verified summary snapshots | Synthetic aggregate statuses; no field values or machine IDs |
| 6 | REPORT-31Z | Document the redesigned navigator and closed module details in operator help | Use exact output contract and browser evidence |
| 7 | WIN-03F | Verify page-size evidence on hosted Windows | Needs WIN-03E; disposable hosted VM |
| 8 | WIN-09E | Verify service process model on hosted Windows | Needs WIN-09D; disposable hosted VM |
| 9 | WIN-17F | Verify certificate Basic Constraints against a disposable store fixture | Needs WIN-17E; synthetic certificate/public metadata |
| 10 | WIN-04B | Add bounded explicit coverage for fixed drive samples | Local read-only drive metadata; synthetic denial and cancellation |
| 11 | WIN-38B | Validate plausibility of UTC offset and time zone evidence | Existing time provider with deterministic fixtures |
| 12 | WIN-31C | Develop a fixture-only contract for registered SDK version metadata | Official local registry source and known version labels only |
| 13 | APP-12C | Preserve corroborated versus contradictory declared hosting hints | Synthetic normalized hints; no discovery paths |
| 14 | APP-13B | Report ordered configuration presence coverage by scope without values | Synthetic typed slots only |
| 15 | APP-14C | Summarize ambiguity in normalized database provider evidence | No connection strings, queries or connections |
| 16 | APP-16G | Add severity coverage readiness for caller-defined intervals | Synthetic normalized counters only |
| 17 | ANALYSIS-35J | Assess storage observation staleness and missing evidence separately | Synthetic normalized samples |
| 18 | ANALYSIS-32D | Explain health readiness outcomes in aggregate reason counts | Synthetic outcomes, no live probes |
| 19 | ANALYSIS-40E | Distinguish blocked compliance rule coverage from explicit noncompliance | Synthetic normalized criteria; not certification |
| 20 | CORE-03E | Classify budget plan coverage for truncated schedules separately from runtime outcome | Pure supplied allocation, no I/O |
| 21 | REP-03I | Exercise exact NDJSON text, order and empty coverage boundaries | Synthetic format checks |
| 22 | REPORT-39J | Test verified bundle comparison with missing and new module coverage | Synthetic snapshots, same-machine requirement preserved |
| 23 | REPORT-37A | Review workbook lossless integers against independently supplied synthetic readings | Synthetic no credential data; desktop Excel separate |
| 24 | REPORT-37B | Verify independent workbook manifest duplicate/extra entry rejection | Synthetic export bundles |
| 25 | REPORT-37C | Add independent fixture for report print disclosure behavior | Hosted browser with synthetic fixture only |
| 26 | REPORT-37D | Verify focused jump and keyboard return in a large synthetic module index | Hosted browser; needs REPORT-31Y |
| 27 | REL-05H | Summarize candidate component evidence counts without listing packages | Synthetic canonical component files only |
| 28 | REL-06E | Check bounded UAT outcome transitions for overlooked NotRun cases | Synthetic candidate records only |
| 29 | MODULE-01E | Update module criterion evidence and Windows status as collector work lands | Requires exact delivered slices and actual test results |
| 30 | REL-04L | Record the new dashboard, Windows package, and remaining Excel acceptance evidence | Only cite observed runs; no release approval |

Prefer independent ready work if a prerequisite is unavailable. Use isolated
portable or hosted synthetic verification. Record Windows runtime versus
portable evidence separately. Mark a module criterion only when its whole
scope is delivered. Never claim desktop Excel use, release acceptance, or
support for additional platforms from a fixture.

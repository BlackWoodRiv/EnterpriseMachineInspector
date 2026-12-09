# Follow-up wave: 30 report, inventory, and release-evidence tasks

This wave is independent of the completed [prior 30 tasks](report-followup-wave.md).
These are selected deliverables, not reported completion. Use
[Development Status](../DEVELOPMENT-STATUS.md) to verify each delivery and to
resolve overlap before editing. Count tasks only after verification and
confirmation on GitHub main. A scoped fixture passing does not close an
unrelated platform, Desktop Excel, or release acceptance gate.

| Order | Task | Deliverable | Verification boundary |
| --- | --- | --- | --- |
| 1 | REPORT-31AC | Measure text and control contrast in hosted offline browser | Synthetic CSS and computed RGB only; first fix a verified failing pair if needed |
| 2 | REPORT-31AD | Separate report coverage evidence from report findings in operator navigation | Use only existing sanitized summary states; don't turn missing coverage into findings |
| 3 | REPORT-31AE | Expose count of matched evidence and reset affordance for a large open module | Preserve no-JavaScript and print access; cover keyboard focus |
| 4 | REPORT-31AF | Add accessible native screen-reader labels to evidence table regions | Test labels and associate only safe module headings |
| 5 | REPORT-31AG | Verify mixed-direction and very long display text in responsive report cells | Synthetic bilingual strings only; keyboard and offline browser |
| 6 | REPORT-31AH | Verify Windows review output shows expected report identity after opt-in export | Synthetic package and manifests; no user HTML or workbook |
| 7 | REP-03J | Compare coverage JSON, CSV, text and NDJSON at explicit zero/partial output boundaries | Use disposable synthetic review bundles, no machine evidence |
| 8 | REPORT-37E | Verify restricted workbook bytes never include raw observation labels | Independent OOXML part parsing with synthetic tokens |
| 9 | REPORT-37F | Verify opt-in hardware worksheet excludes one unauthorized typed candidate without hiding permitted counts | Use synthetic normalized records and no wider allowlist |
| 10 | REPORT-37G | Exercise sidecar size and checksum failures in actual workbook validation entry point | Independent synthetic export, no signature assertions |
| 11 | REPORT-39K | Reject bundle comparisons when an otherwise matching machine identifier differs | Synthetic verified bundles; don't weaken same-machine confirmation |
| 12 | REPORT-36G | Summarize multiple explicit exclusions across compared stable snapshot fields | Counts only, no raw fields or investigation targets |
| 13 | WIN-03G | Add native-system allocation granularity units as a separate hardware observation | Local benign OS metadata only; disposable Windows verification separate |
| 14 | WIN-04C | Verify fixed drive enumeration coverage fields on disposable hosted Windows | No new live storage probes; compare current output semantics only |
| 15 | WIN-09F | Verify unrecognized service model bit combinations stay unresolved | Synthetic SCM flags and status only; no service modification |
| 16 | WIN-17G | Differentiate non-CA certificate extension with no path length from a missing extension | Synthetic public DER only; no keys, network or trust operations |
| 17 | WIN-31D | Validate architectural scope and rejection for synthetic SDK registration adapters | No live registry collection or inference of installed SDK availability |
| 18 | WIN-38C | Exercise daylight saving transition and offset evidence at exact instants | Deterministic time-zone rules without clock, time service or registry writes |
| 19 | APP-12D | Summarize conflicting declaration counts across independent synthetic app candidates | Counts only, no identity, discovery paths or executable inspection |
| 20 | APP-13C | Distinguish declaration evidence with insufficient scope from explicitly absent setting | Synthetic typed flags only; no names or values |
| 21 | APP-14D | Compare normalized provider ambiguity across two bounded groups of fixture results | No connections, credentials, connection strings or queries |
| 22 | APP-16H | Distinguish diagnostics readiness with unknown severity from complete explicitly requested coverage | Synthetic counters only, no live logs or payloads |
| 23 | ANALYSIS-35K | Assess when fixed-volume byte observations are too far apart in time for a shared verdict | Synthetic measurement timestamps; no filesystem reads |
| 24 | ANALYSIS-40F | Explain aggregate policy criterion outcomes while keeping blocked coverage explicit | Synthetic results; not policy certification |
| 25 | CORE-03G | Test pure budget coverage under exact zero, near-exhausted and deterministic reordering cases | No runtime execution or thread changes |
| 26 | REL-05I | Verify aggregate component comparison stays invariant under order and relationship-only changes | Canonical synthetic inventories; no binary trust or identity claims |
| 27 | REL-06F | Check release evidence bounds for cross-bound candidate evidence without accepting mismatched identity | Synthetic candidate records; not release approval |
| 28 | REL-04M | Document version eligibility and exact limitations of package/report acceptance | Evidence actually observed, no new supported platform claim |
| 29 | MODULE-01F | Update narrow module criteria only where this wave establishes verified outcomes | Preserve unmet requirements; list exact local and Windows evidence separately |
| 30 | REPORT-31AI | Record this wave's actual browser and workbook acceptance outcomes | Offer desktop Excel verification only if a separately authorized environment is available |

Prefer independent ready work if prerequisites are unavailable. Keep all input
synthetic or in existing disposable CI; do not touch an operator machine or
production data. Continue shared-file work only after checking active
reservations and recording an exact overlap boundary.

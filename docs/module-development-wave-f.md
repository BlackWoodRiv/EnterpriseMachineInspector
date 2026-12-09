# Module development wave F

Thirty implementation and validation items selected from the current status and open master-plan criteria. This is a queue, not evidence of delivery or release readiness. Follow [AGENTS.md](../AGENTS.md), check active ownership and existing coverage before claiming, and record each actual result in [DEVELOPMENT-STATUS.md](../DEVELOPMENT-STATUS.md). Existing owners keep their scopes; this list does not reserve implementation paths. Only one active reservation at a time per implementation owner.

Baseline: [`30152d1`](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/30152d194806cfbd69dfa24e2443034ae31a3f17). The independent hosted allocation comparison matched in [run 48269404919](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48269404919); it is not counted in this wave.

| # | Task | Acceptance target | Check |
|---:|---|---|---|
| 1 | WIN-02E | Distinguish matching, differing and unavailable registry/runtime build evidence | Portable focused fixtures and unchanged public contract where applicable |
| 2 | WIN-02F | Add scoped hosted assertion for OS build and machine architecture | Exact headed Windows CI evidence or explicit unavailable result |
| 3 | WIN-02G | Publish explicit provenance for upgrade-reported installation dates in module output | Portable focused fixtures and unchanged public contract where applicable |
| 4 | WIN-03O | Count processors represented by legacy runtime cache cross-check coverage | Portable focused fixtures and unchanged public contract where applicable |
| 5 | WIN-03P | Verify coherent installed versus usable memory on hosted Windows | Exact headed Windows CI evidence or explicit unavailable result |
| 6 | WIN-04M | Distinguish absent allocation geometry from failed collection in fixed-volume coverage | Portable focused fixtures and unchanged public contract where applicable |
| 7 | WIN-04N | Add a synthetic regression for inconsistent available and total volume capacity | Portable focused fixtures and unchanged public contract where applicable |
| 8 | WIN-06I | Expose bounded count of known interface prefix lengths by family | Portable focused fixtures and unchanged public contract where applicable |
| 9 | WIN-06J | Test unknown prefix coverage independently of absent IPv6 addresses | Portable focused fixtures and unchanged public contract where applicable |
| 10 | WIN-08F | Summarize version coverage for machine and current-user uninstall scopes | Portable focused fixtures and unchanged public contract where applicable |
| 11 | WIN-08G | Test wrong-type uninstall metadata without treating it as empty | Portable focused fixtures and unchanged public contract where applicable |
| 12 | WIN-09K | Verify service delayed-start field against the hosted SCM for comparable rows | Exact headed Windows CI evidence or explicit unavailable result |
| 13 | WIN-09L | Verify missing PID coverage separately from stopped service state | Portable focused fixtures and unchanged public contract where applicable |
| 14 | WIN-10G | Cross-check process thread-count types and aggregate coverage on hosted Windows | Exact headed Windows CI evidence or explicit unavailable result |
| 15 | WIN-10H | Distinguish observed zero accumulated CPU time from unmeasured samples (negative-value fixtures were already covered) | Portable focused fixtures and unchanged public contract where applicable |
| 16 | WIN-17L | Distinguish invalid validity intervals from unavailable duration on synthetic certificate metadata | Portable focused fixtures and unchanged public contract where applicable |
| 17 | WIN-17M | Verify public certificate version and duration coverage against disposable fixture evidence | Portable focused fixtures and unchanged public contract where applicable |
| 18 | WIN-20B | Preserve per-folder availability when another fixed local task folder is absent | Portable focused fixtures and unchanged public contract where applicable |
| 19 | WIN-21B | Distinguish empty and inaccessible local startup declaration views using fixtures | Portable focused fixtures and unchanged public contract where applicable |
| 20 | WIN-23B | Preserve unknown versus absent reboot marker status when one local source is denied | Portable focused fixtures and unchanged public contract where applicable |
| 21 | WIN-24B | Test bounded local-share enumeration truncation without exposing new fields | Portable focused fixtures and unchanged public contract where applicable |
| 22 | WIN-26B | Test bounded driver service coverage for unsupported SCM type flags | Portable focused fixtures and unchanged public contract where applicable |
| 23 | WIN-28C | Distinguish false and unavailable CPUID hypervisor evidence in summary coverage | Portable focused fixtures and unchanged public contract where applicable |
| 24 | WIN-31I | Verify SDK architecture and major-count consistency in current Windows package | Exact headed Windows CI evidence or explicit unavailable result |
| 25 | WIN-38H | Verify signed UTC-minute offset against current hosted Windows offset | Exact headed Windows CI evidence or explicit unavailable result |
| 26 | REPORT-31AK | Verify offline module search handles no results and clears filters by keyboard | Portable focused fixtures and unchanged public contract where applicable |
| 27 | REPORT-31AL | Verify visible focus and module details remain closed during offline initial render | Portable focused fixtures and unchanged public contract where applicable |
| 28 | REPORT-37I | Verify workbook round-trip for numeric levels and unit labels with synthetic data | Portable focused fixtures and unchanged public contract where applicable |
| 29 | REPORT-39L | Verify comparing identical normalized inputs has stable public schema and no false drift | Portable focused fixtures and unchanged public contract where applicable |
| 30 | REL-04P | Record exact new wave validation, remaining gates and regenerate project status if rubric changes | Trace to accepted evidence and regenerate/check documentation |

Keep all new coverage local, read-only and bounded. Use sanitized synthetic fixtures only. Hosted CI does not replace real operator acceptance, Windows compatibility, desktop Excel or signed release checks. If existing coverage or an external dependency blocks an item, record the reason before selecting a distinct ready item.

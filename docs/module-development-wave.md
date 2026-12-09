# Module development wave: 30 selected tasks

The [previous report-quality wave](report-quality-wave.md) is verified and is
not counted here. The owner prioritized developing actual module capabilities.
Rows are deliverables to verify individually on GitHub main, not claims of
completion. The separate planning commit does not count.

| Order | Task | Module deliverable | Scope and evidence boundary |
| --- | --- | --- | --- |
| 1 | WIN-31E | Collect installer-declared .NET SDK versions by architecture | Read only the Windows installer SDK view; do not infer disk presence |
| 2 | WIN-31F | Verify declared SDK versions in the hosted Windows package smoke | Disposable runner only; compare typed registry evidence; depends on WIN-31E |
| 3 | WIN-03H | Inventory processor package totals using Windows topology relationships | Aggregate hardware counts only; no firmware writes |
| 4 | WIN-03I | Inventory physical core and logical processor counts by Windows topology relationship | Aggregate counts; don't infer virtual hardware from totals; can share native topology adapter |
| 5 | WIN-03J | Report CPU cache counts and total bytes separately by cache level | Bounded native hardware summaries with synthetic descriptors |
| 6 | WIN-03K | Expose CPU cache line-size range and distinct cache type counts | Uses verified topology cache adapter and portable fixtures |
| 7 | WIN-04D | Add drive filesystem coverage counters independent of capacity coverage | Read only fixed-drive metadata; no files, partitions, or mounted folder traversal |
| 8 | WIN-04E | Differentiate usable free-space values from unavailable capacity and inconsistent samples | Add typed derived coverage and preserve original observations |
| 9 | WIN-04F | Report basic read-only volume filesystem flags for the same fixed-volume sample | Supported local volume metadata only; no mount/unmount or content reads |
| 10 | WIN-06D | Report interface operational state as a locally observed value with coverage | Active probing and remote endpoints excluded |
| 11 | WIN-06E | Separate reported link speed from unavailable speed in local interface inventory | No packet capture, scans, or destination data |
| 12 | WIN-06F | Aggregate network interface coverage by operational status and local addressing family | Counts only; no public network lookups |
| 13 | WIN-08B | Add bounded aggregate coverage by uninstall registration scope and registry view | Read only existing uninstall inventory, no additional app/user paths |
| 14 | WIN-08C | Separate registered install date parsing outcomes from missing publisher metadata | Synthetic registry values; retain no raw malformed date |
| 15 | WIN-09G | Report aggregate SCM service state coverage and type-resolution counts | Existing SCM inventory only; no service changes or binary/account metadata |
| 16 | WIN-09H | Distinguish stopped service configuration from running observation coverage in the report | Counts only from existing read-only SCM snapshot |
| 17 | WIN-10C | Add aggregate working-set evidence counts and unavailable-status counts | Do not expose command lines or new identities |
| 18 | WIN-10D | Add conservative local process CPU-time coverage by evidence status | Same sampled process metadata; no additional process handles needed |
| 19 | WIN-17H | Report certificate lifetime coverage using fixed expiry windows | Use existing public validity evidence only; not trust or revocation |
| 20 | WIN-17I | Summarize declared certificate extension coverage by store | Use only status counts; no new stores, keys or chain retrieval |
| 21 | WIN-38D | Report observed daylight-saving state for the UTC snapshot without inferring synchronization | Existing TimeProvider and timezone rules only |
| 22 | WIN-38E | Summarize configured Windows Time policy coverage separately from local settings | Pure normalized states; no new registry path or network activity |
| 23 | ANALYSIS-35L | Summarize hardware evidence quality from exact reported units and availability | Normalized read-only hardware records, no new collection |
| 24 | ANALYSIS-35M | Surface once-per-volume local storage timing/context coverage in normalized health view | Synthetic inputs, not production paths |
| 25 | APP-12E | Distinguish candidate deployment type hints from contradictory runtime declarations | Normalized synthetic declarations only |
| 26 | WIN-04G | Summarize fixed-volume feature flag coverage separately from each individual feature | Existing local filesystem flag evidence only; no new native calls |
| 27 | APP-16I | Report explicitly observed diagnostic coverage intervals without claiming historical completeness | Synthetic aggregate counters only, no logs |
| 28 | REPORT-36H | Show which collector coverage transitions affect comparability at module level | Only normalized module status pairs; no machine identifiers |
| 29 | MODULE-01G | Record acceptance criteria for newly delivered exact module capability slices | Use verified deliveries only; leave broader criteria and runtime gaps visible |
| 30 | REL-04N | Record the Windows and portable verification results for module additions | No changes to signing, deployment or platform support claims |

The initially selected APP-14E was under independent ownership when WIN-04G replaced row 26. APP-14E stays in development status and is not counted in this wave; its reservation was not changed.

Use [development status](../DEVELOPMENT-STATUS.md) to reserve a ready task,
identify overlap, and record exact fixture or applicable hosted Windows
results. Do not equate any single collector step with support for every
platform or with release acceptance. Keep OS reads benign and local, use
disposable Windows runners for native tests, never act on the operator's
computer, and do not collect credentials, sensitive paths, or private logs.
Only the supplied approved scope is in bounds; use synthetic normalized data
where a live source is not appropriate.

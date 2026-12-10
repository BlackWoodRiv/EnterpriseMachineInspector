# Task 31: Report experience and multi-format export

Status: **partially delivered**. The report navigation and follow-up wave is
complete; this brief still includes wider report features and acceptance gates.
Use the exact evidence below rather than treating an entire format as verified.

| Area | Evidence now | Not yet established |
| --- | --- | --- |
| Offline HTML | [Hosted Chromium](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48239702728) exercised a 40-module index, keyboard focus and return, closed disclosures, mobile layout, search, pagination, print and no-script access on synthetic data. [Hosted Windows package smoke](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48239702779) ran the actual win-x64 package. | A checked contrast baseline across report states, visual acceptance across browser families, richer finding/severity navigation, and an independent native PDF exporter. |
| Excel | [Windows/Linux review fixtures](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48239702866) cover the aggregate and opt-in hardware workbooks, exact integer encoding, and export integrity. | Desktop Excel open/filter/usability has not run. Findings and other typed sections are not part of the current allowlist. |
| JSON, CSV, text and NDJSON | The same review fixtures test verified projection and fail-closed output for synthetic bundles. | This does not establish compatibility with every consumer or allow detailed sensitive exports. |

Next independent engineering checks: measure contrast for text and controls in
light, dark and print states, and preserve explicit coverage when improving
findings navigation. Keep actual Excel review separate from workbook structure
checks; use only a synthetic workbook for that review.

## Report-quality wave acceptance update

The [report-quality wave](report-quality-wave.md) delivered these scoped
changes and verification. None of the runs used an operator report or Desktop
Excel.

| Area | Confirmed evidence | Remaining gap |
| --- | --- | --- |
| Browsing and accessibility | [Hosted Chromium](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48242335467) checked selected text and control contrast pairs, accessible table labels, the per-module reset, native report section navigation and long mixed Persian/Latin values at a narrow viewport. | Broader assistive-technology and browser coverage; visual sign-off beyond the tested fixture. |
| Source report preservation | [Self-contained Windows smoke](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48244458388) validated an opt-in hardware export and compared the original report identity and artifact bytes before and after the export. | No manual use of Excel or actual release acceptance. |
| Workbook and text exports | [Windows and Linux fixtures](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48244775914) passed sparse and empty coverage boundaries, no raw restricted workbook labels, restricted numeric-row exclusion, and canonical checksum/size handling. | An actual Desktop Excel open, filter, readability and no-repair check remains not run. |

Complete the Desktop Excel check only in an explicitly authorized fixture
environment. Bind the result to the candidate hash and Excel version; do not
infer desktop acceptance from OOXML parsing or browser print.

## Offline dashboard redesign

The visual language is inspired by the translucent reporting workspace in
[Insoftex’s dark dashboard](https://dribbble.com/shots/27523416-Dark-Glassmorphism-Reports-Dashboard-UI)
and the soft layers of [Miguel Ángel Avila’s design](https://dribbble.com/shots/26136889-Glassmorphism-Dashboard).
EMI renders its own blue-and-jade surfaces, compact navigation and split overview; it does not load their assets or link to them from generated reports.
A small-screen navigation button leaves the overview in view by default. Without JavaScript, the sidebar and evidence remain reachable.

- The sidebar puts recorded modules and the scoped **Files & folders** view in one place. A selection focuses the center workspace; module disclosures remain closed until opened. The overview, inventory, and findings remain directly reachable.
- Inventory cards and grids consume only the current report's present Module 03, 04, and 06 observations. Drive capacity is per drive letter, not per physical disk. The usage meter is omitted when evidence is unavailable or not comparable. Recorded IPs are local configuration, not reachability evidence.
- Module 19 retains selected non-Windows roots only, metadata counts, coverage caps and exclusions. Nothing here increases collector scope or rescans the system. Without scope evidence, the section says so explicitly.
- Search matches normalized terms across every row, including later pages. Modules and findings also filter evidence status. Pagination is screen-only; print preserves every row inside explicitly opened module sections. The offline CSP and JSON schema are unchanged.

## Executive and technical report wave

The reference is the official [Invicti executive report example](https://docs.invicti.com/ie-is/img/reports_img/executive-report-overview.png),
its [actions summary](https://docs.invicti.com/ie-is/img/reports_img/executive-vulnerability-summary.png), and
the separation between summary and detail in the [technical report](https://docs.invicti.com/ie-is/technical-report).
Adapt the presentation, not the web scanning behavior or severity model.

1. Executive brief: show coverage gaps, recorded rule matches, and declarations that merit confirmation with specific review links.
   Empty and unassessed must be explicit. A normalized rule match is not a confirmed issue.
2. Evidence workspace: preserve category/evidence search, add stable links to module evidence, and separate observation,
   inference, and unavailable coverage. Add a dedicated rule detail card and grouping by action in a subsequent slice.
3. Decision views: add review-ready inventory summaries with drill-down stable across print/no JavaScript, and add
   a change view only when the operator supplies two verified comparable reports. No automatic baseline or unsupported severity.
4. Acceptance: compare desktop and narrow/mobile screenshots, verify shell and drawer navigation by keyboard, exercise
   findings search and evidence links, validate report integrity, and keep the JSON contract and read boundaries unchanged.

## Scope and design

1. **Offline HTML dashboard.** Put overall scan status, coverage and important
   findings first. Let the reader go from a finding to supporting evidence,
   then to its module and provenance. Add local search, status and severity
   filters, sorting, expandable details, and a consistent view of missing,
   denied, partial and not-run evidence. Design responsive tables and
   navigation for laptop and phone widths, accessible focus and keyboard
   behavior, meaningful labels, readable contrast and a print stylesheet.
   Support mixed-direction report values with isolated text and stable
   English technical field names. Keep the report useful without JavaScript.
2. **Excel workbook (.xlsx).** Put an overview and coverage sheet first, then
   structured findings and eligible observations. Use native typed dates
   (with explicit UTC), numbers and booleans, filters, frozen headers, and
   clear units, sources and coverage. Keep identifiers or precision-sensitive
   integers as text where numeric conversion would alter them. Avoid macros,
   formulas, external links and remote data. Treat untrusted text as literal
   cells and test spreadsheet-formula injection inputs. Define sheet and row
   limits with explicit omission counts or a bounded split strategy.
3. **Other outputs.** Preserve versioned JSON for integrations. Provide
   clearly scoped CSV for downstream analysis (with published encoding and
   formula-injection handling), and print-ready HTML for PDF creation. Add a
   native PDF exporter only after offline portability, Unicode and accessible
   layout are proven. Evaluate Markdown or NDJSON against concrete consumer
   needs; don't duplicate existing outputs merely to increase format count.
4. **Safe publication.** Preserve report classification, access controls and
   integrity checks for each new artifact. Keep full-detail local output
   separate from explicitly opted-in, aggregate-only exports. Never include
   usable credentials or keys. Do not fetch external assets, use telemetry, or
   place restricted content in error messages. Preserve existing exit and
   schema behavior unless a versioned compatibility decision documents a
   change. Coordinate CLI, manifest, validator and shared schema changes before
   implementation.

## Acceptance

- Render the same synthetic snapshot in HTML, XLSX, CSV and existing JSON.
  Verify counts, status, units, typed values, classification and artifact
  integrity agree. Document format-specific handling of precision and
  untrusted text rather than silently changing evidence.
- Test partial, denied, empty and large reports, long mixed-direction text,
  HTML injection strings, spreadsheet formula prefixes, unsupported format
  arguments and tampered artifacts. Validate output offline with network
  access disabled.
- Review screenshots at desktop/mobile widths and print preview. Test keyboard
  navigation and check color contrast. Verify the workbook opens and filters
  in an actual Windows Excel or approved equivalent when available; distinguish
  that result from structural XLSX checks.
- Enforce resource limits with a representative synthetic large report,
  write documentation, and record which portable and Windows checks passed.
  Gate release claims separately.

Use the [Master Plan](../EMI-MASTER-PLAN-v1.0.0.md) sections on reporting and
P14–P15, the [review command guide](report-review.md), and the
[release checklist](release-verification.md).

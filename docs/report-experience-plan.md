# Task 31: Report experience and multi-format export

Status: queued as the priority task after the 30-task development batch. This
is the implementation brief, not evidence that the features have shipped.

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

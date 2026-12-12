# Configuration analysis v2 status

Updated 2026-12-12. This document tracks Module 19 against the v2 plan. The catalog has 300 entries. Its distribution differs from the original 15-group plan.

| Area | Status | Delivered behavior and remaining work |
|---|---|---|
| Scan workflow | Implemented | Full Scan keeps the existing menu and accepts up to four numbered project folders. Automatic discovery has no separate 64-file cap; the automatic per-file limit is 100 MiB, and existing traversal and report artifact budgets remain. Reports default to a private directory beside the executable. |
| Rule catalog | Implemented | 60 inference rules and 240 literal profile checks. The catalog and fixtures cover JSON, XML configuration, MSBuild and text assignments. |
| Format support | Partial | JSON, JSONC and XML use structured readers. MSBuild checks unconditional literal properties. Approved INI files now use bounded section-aware structural checks (simple section headers and single-line equals assignments); duplicate declarations and unsupported dialect syntax yield partial coverage. Approved TOML and YAML files now have conservative structural checks for simple tables/mappings, scoped keys and duplicates; unsupported arrays, anchors, multiline values and other constructs are explicitly partial. Generic text matches for these formats are supplemental. Properties has dedicated logical-line, separator, escaped-key, Unicode-escape and continuation checks with duplicate and comment evidence; generic text findings are supplemental. CONF and CNF still use text rules. Full grammar support, JSON5 and Dockerfile handling are pending. |
| Mixed and malformed inputs | Partial | Text can contain a whole JSON object or bounded embedded whole-line objects spanning up to 64 lines and 32 KiB each, with up to 32 candidates. Incomplete candidates yield partial coverage. Recovered findings remain supplemental and comments are excluded from fragment discovery. JSON and XML parse failures can retain unverified line-based findings. Broader recovery remains pending. |
| Comment analysis | Partial | Selected JSON and XML settings, plus whole-line and inline text comments, have separate evidence. Simple YAML and TOML hash-comment recognition now preserves comment outcomes and excludes generic semicolon/slash delimiters; multiline and additional format-specific comment signals remain pending. |
| File comparison | Partial | Sibling appsettings files are compared for selected boolean settings, Kestrel limits and log levels. Literal web.config and sibling web.*.config files are compared for selected boolean, error-mode and hosting-model declarations; XML transforms, external and duplicate declarations are excluded. Findings identify fixed keys and file numbers, never literal values. Runtime IIS, deployment and framework comparisons remain pending. |
| Report and integrity | Implemented | Search, filtering, ordering, review labels and five Analysis documents. Validation checks supplemental artifact hashes. Source file contents and credential values stay outside the report. |
| Specialized checks | Partial | Literal profile checks cover selected framework and application settings. Expand coverage for authorization, data handling, database settings, networking, TLS and deployment. Review overlap with existing rules before expanding the catalog. |
| Risk and evidence | Partial | Review priority, confidence and provisional environment hints are displayed. Recognized appsettings and web filenames distinguish production-like, development-like and test/staging-like contexts; runtime environment remains unverified. Incomplete, commented and supplemental evidence do not receive active production priority. Typed evidence coordinates are implemented for supported diagnostic and structural findings, with explicit Unknown for unlocated or ambiguous evidence and normalized line offsets for embedded fragments. Columns distinguish UTF-8 bytes from XML reader characters. All 60 inference rules and 240 literal profile rules have mapped recommendations (individual inference and category-specific profile guidance). Portable tests cover every ID and comment/supplemental precedence. Remaining location coverage review is open. |
| Performance and portable QA | Verified on Linux | Earlier Release build, 3849 assertions and interactive console smoke passed. Run 1744 built and passed Windows smoke but portable validation failed on the old manifest-size fixture; the fixture was updated in ANALYSIS-V2-09; CI 1746 and its dashboard and report review workflows passed. CI 1751 also passed for the TOML/YAML structural changes. CI 1757 passed for provisional risk review. CI 1762 passed for bounded multiline JSON recovery. CI 1768 and 1775 passed for literal XML comparisons and Properties structure respectively. CI 1780 passed for the line-allocation and dialect-comment change. CI 1790 passed for evidence coordinates. The recommendation delivery passed 4579 portable assertions and report review checks 528. Browser run 482 failed on a fragment-navigation timing assertion; after synchronizing URL and focus, browser 483 and CI 1794/1796 passed. The tracked browser tests previously passed on Chromium 158. The text line budget is now checked before splitting into a line array; comment stripping now avoids eager line-sized buffers when no comment delimiter is present. Synthetic exact-100 MiB and limit-plus-one JSON fixtures are implemented; their CI is pending. Whole-file decoding, representative large-document/report memory measurements and native file reads remain open. |
| Native Windows acceptance | Pending | Run the Windows smoke suite and the disposable project scenario in the inventory guide. Verify file enumeration, permissions, cancellation and output beside the executable. |

## References

- [Inference rules](config-inference-rules.md)
- [Literal value checks](config-value-rules.md)
- [Inventory behavior and Windows acceptance procedure](data-volume-metadata-inventory.md)
- [Project development status](../DEVELOPMENT-STATUS.md)

## Remaining-only queue

Verified individual deliveries are retained in the development ledger, not repeated in this queue. A verified bounded feature does not imply full format conformance.

- Complete INI dialect policy, YAML and TOML grammar coverage; add JSON5, Dockerfile, CONF and CNF support. Properties structural fixtures passed; broader encoding and profile applicability still require review.
- Broaden malformed/mixed recovery and format-specific multiline comment handling.
- Complete framework and deployment comparisons without inferring runtime precedence.
- Reconcile the 300-rule catalog with the original category targets and complete specialist profiles.
- Review remaining evidence location coverage.
- Verify the synthetic 100 MiB boundary and allocation changes in ANALYSIS-V2-17; measure representative large-document and report memory use and verify native Windows project scenarios.

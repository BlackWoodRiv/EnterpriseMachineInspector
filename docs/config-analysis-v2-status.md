# Configuration analysis v2 status

Updated 2026-12-12. This document tracks Module 19 against the v2 plan. The catalog has 300 entries. Its distribution differs from the original 15-group plan.

| Area | Status | Delivered behavior and remaining work |
|---|---|---|
| Scan workflow | Implemented | Full Scan keeps the existing menu and accepts up to four numbered project folders. Automatic discovery has no separate 64-file cap; the automatic per-file limit is 100 MiB, and existing traversal and report artifact budgets remain. Reports default to a private directory beside the executable. |
| Rule catalog | Implemented | 60 inference rules and 240 literal profile checks. The catalog and fixtures cover JSON, XML configuration, MSBuild and text assignments. |
| Format support | Partial | JSON, JSONC and XML use structured readers. MSBuild checks unconditional literal properties. Approved INI files now use bounded section-aware structural checks (simple section headers and single-line equals assignments); duplicate declarations and unsupported dialect syntax yield partial coverage. Approved TOML and YAML files now have conservative structural checks for simple tables/mappings, scoped keys and duplicates; unsupported arrays, anchors, multiline values and other constructs are explicitly partial. Generic text matches for these formats are supplemental. CONF, CNF and properties still use text rules. Full grammar support, JSON5 and Dockerfile handling are pending. |
| Mixed and malformed inputs | Partial | Text can contain a whole JSON object or bounded embedded whole-line objects spanning up to 64 lines and 32 KiB each, with up to 32 candidates. Incomplete candidates yield partial coverage. Recovered findings remain supplemental and comments are excluded from fragment discovery. JSON and XML parse failures can retain unverified line-based findings. Broader recovery remains pending. |
| Comment analysis | Partial | Selected JSON and XML settings, plus whole-line and inline text comments, have separate evidence. General format-specific comment handling and additional signals remain pending. |
| File comparison | Partial | Sibling appsettings files are compared for selected boolean settings, Kestrel limits and log levels. Literal web.config and sibling web.*.config files are compared for selected boolean, error-mode and hosting-model declarations; XML transforms, external and duplicate declarations are excluded. Findings identify fixed keys and file numbers, never literal values. Runtime IIS, deployment and framework comparisons remain pending. |
| Report and integrity | Implemented | Search, filtering, ordering, review labels and five Analysis documents. Validation checks supplemental artifact hashes. Source file contents and credential values stay outside the report. |
| Specialized checks | Partial | Literal profile checks cover selected framework and application settings. Expand coverage for authorization, data handling, database settings, networking, TLS and deployment. Review overlap with existing rules before expanding the catalog. |
| Risk and evidence | Partial | Review priority, confidence and provisional environment hints are displayed. Recognized appsettings and web filenames distinguish production-like, development-like and test/staging-like contexts; runtime environment remains unverified. Incomplete, commented and supplemental evidence do not receive active production priority. Consistent location fields and additional rule-specific recommendations remain pending. |
| Performance and portable QA | Verified on Linux | Earlier Release build, 3849 assertions and interactive console smoke passed. Run 1744 built and passed Windows smoke but portable validation failed on the old manifest-size fixture; the fixture was updated in ANALYSIS-V2-09; CI 1746 and its dashboard and report review workflows passed. CI 1751 also passed for the TOML/YAML structural changes. CI 1757 passed for provisional risk review. Subsequent fragment recovery and XML comparison changes require their own CI evidence. The tracked browser tests previously passed on Chromium 158. |
| Native Windows acceptance | Pending | Run the Windows smoke suite and the disposable project scenario in the inventory guide. Verify file enumeration, permissions, cancellation and output beside the executable. |

## References

- [Inference rules](config-inference-rules.md)
- [Literal value checks](config-value-rules.md)
- [Inventory behavior and Windows acceptance procedure](data-volume-metadata-inventory.md)
- [Project development status](../DEVELOPMENT-STATUS.md)

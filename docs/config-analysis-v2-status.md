# Configuration analysis v2 status

Updated 2026-12-12. This document tracks Module 19 against the v2 plan. The catalog has 300 entries. Its distribution differs from the original 15-group plan.

| Area | Status | Delivered behavior and remaining work |
|---|---|---|
| Scan workflow | Implemented | Full Scan keeps the existing menu and accepts up to four numbered project folders. Automatic discovery has no separate 64-file cap; the automatic per-file limit is 100 MiB, and existing traversal and report artifact budgets remain. Reports default to a private directory beside the executable. |
| Rule catalog | Implemented | 60 inference rules and 240 literal profile checks. The catalog and fixtures cover JSON, XML configuration, MSBuild and text assignments. |
| Format support | Partial | JSON, JSONC and XML use structured readers. MSBuild checks unconditional literal properties. Approved INI files now use bounded section-aware structural checks (simple section headers and single-line equals assignments); duplicate declarations and unsupported dialect syntax yield partial coverage. YAML, TOML, CONF, CNF and properties files still use text rules. Full dialect support, JSON5 and Dockerfile handling are pending. |
| Mixed and malformed inputs | Partial | Text can contain a whole JSON object or bounded single-line fragments. JSON and XML parse failures can retain unverified line-based findings. Broader fragment recovery remains pending. |
| Comment analysis | Partial | Selected JSON and XML settings, plus whole-line and inline text comments, have separate evidence. General format-specific comment handling and additional signals remain pending. |
| File comparison | Partial | Sibling appsettings files are compared for selected boolean settings, Kestrel limits and log levels. Findings identify keys and file numbers. IIS, deployment and framework comparisons remain pending. |
| Report and integrity | Implemented | Search, filtering, ordering, review labels and five Analysis documents. Validation checks supplemental artifact hashes. Source file contents and credential values stay outside the report. |
| Specialized checks | Partial | Literal profile checks cover selected framework and application settings. Expand coverage for authorization, data handling, database settings, networking, TLS and deployment. Review overlap with existing rules before expanding the catalog. |
| Risk and evidence | Partial | Review priority and confidence are displayed. Environment-aware severity, consistent location fields and rule-specific recommendations remain pending. |
| Performance and portable QA | Verified on Linux | Release build, 3849 assertions and interactive console smoke passed. The tracked browser tests previously passed on Chromium 158. |
| Native Windows acceptance | Pending | Run the Windows smoke suite and the disposable project scenario in the inventory guide. Verify file enumeration, permissions, cancellation and output beside the executable. |

## References

- [Inference rules](config-inference-rules.md)
- [Literal value checks](config-value-rules.md)
- [Inventory behavior and Windows acceptance procedure](data-volume-metadata-inventory.md)
- [Project development status](../DEVELOPMENT-STATUS.md)

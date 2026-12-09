# Module functionality and validation: 30-task wave

This wave follows [the completed module-development wave](module-development-wave.md) and follows the [master plan](../EMI-MASTER-PLAN-v1.0.0.md). These are selected deliverables, not claims of completion. The planning commit and prior completed tasks do not count. Keep independent ownership, preserve pending evidence, and prefer real module functionality once the Windows gate is unblocked.

| Order | Task | Deliverable | Acceptance boundary |
| --- | --- | --- | --- |
| 1 | WIN-04H | Fix hosted fixed-drive selection assertions to validate the three declared discovery fields independently | Keep exact count, source and type gates; do not constrain unrelated capability evidence |
| 2 | WIN-04I | Compare declared filesystem capability bits against an independent Windows native query in hosted smoke | System volume in disposable runner; no labels or serials |
| 3 | WIN-03M | Verify cache size totals and line-size ranges against independent CIM evidence where available | Explicitly distinguish unavailable CIM from verified |
| 4 | WIN-08D | Add aggregate coverage of publisher and version metadata per uninstall view | Counts only; no new registry scope |
| 5 | WIN-08E | Distinguish blank and unavailable install dates in normalized coverage | Bounded existing registry view |
| 6 | WIN-09I | Summarize service runtime states lacking usable process IDs | Existing SCM observations only |
| 7 | WIN-09J | Break down automatic-start delayed flag availability | Existing bounded statuses only |
| 8 | WIN-10E | Summarize accessible process-handle count metadata when supported | Local OS scalar only, no handle targets |
| 9 | WIN-10F | Summarize process thread-count coverage | Bounded counts only, no call stacks |
| 10 | WIN-06G | Emit aggregate interface MTU coverage by address family | No network traffic or new addresses |
| 11 | WIN-06H | Show observed DHCP mode coverage independent of IPv4 properties availability | Existing local read-only interface observations |
| 12 | WIN-31G | Summarize declared SDK major versions by installer architecture | No disk presence claims |
| 13 | WIN-31H | Distinguish readable no-runtime entries from unavailable installer scopes | Bounded views only |
| 14 | WIN-38F | Report local UTC offset in minutes as typed evidence | One captured instant; no reachability or sync claim |
| 15 | WIN-38G | Distinguish missing, unknown, and configured Windows Time modes | No network requests or external server names |
| 16 | WIN-17J | Summarize public certificate validity-window duration bands | No certificate identities or keys added |
| 17 | WIN-17K | Summarize observable public certificate version coverage | No certificate identities or key material |
| 18 | WIN-02C | Validate Windows release family metadata from existing documented registry values | Bounded allowlisted metadata; no activation identifiers |
| 19 | WIN-02D | Separate OS build revision availability from major build evidence | Read-only typed scalar; missing does not equal zero |
| 20 | WIN-03N | Add typed coverage for physical versus OS-usable RAM comparisons | Preserve unavailable and incoherent evidence independently |
| 21 | WIN-04J | Project capacity-known and filesystem-known volume intersections | Counts only; independent coverage |
| 22 | WIN-04K | Project allocation-unit evidence availability for existing fixed roots | Bounded read-only system volume API; no file content |
| 23 | REPORT-36I | Summarize stable changed-field counts separately from uncomparable counts | Aggregate report metadata; no underlying values |
| 24 | REPORT-36J | Show omitted-module counts by input side in normalized drift output | No payload or identifiers |
| 25 | REPORT-05G | Compute longest uncovered span in a bounded snapshot review window | Normalized timestamps only |
| 26 | REPORT-05H | Separate exact duplicate timestamps from unique snapshot coverage | Synthetic fixtures; caller-provided metadata only |
| 27 | REPORT-31AJ | Make reviewed coverage links expose scope and unavailable status to keyboard users | Offline generated report; hosted accessibility regression |
| 28 | REPORT-37H | Verify worksheet typing parity for aggregate zero, missing, and not-collected values | Synthetic and independent workbook reader; desktop Excel remains separate |
| 29 | MODULE-01H | Update exact module rubric and platform evidence from completed wave rows | No percent bump without criterion evidence |
| 30 | REL-04O | Reconcile hosted and portable wave evidence and document pending prerequisites | No release or operator acceptance inferred |

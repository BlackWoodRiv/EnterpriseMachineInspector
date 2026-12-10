# Offline evidence report work plan

The output remains a self-contained `index.html`. This is a reporting redesign, not a vulnerability scanner or a claim that the machine is safe. Keep all existing report data and its classification boundaries.

1. Keep the executive overview, coverage and findings separate from the detail views. Clearly mark assessed, partial and not assessed evidence. Use headings, readable mobile layouts, and concise remediation recommendations linked to their actual evidence.
2. Keep the module jump index and initial closed disclosures. In each opened module, give the reader a named evidence grid with text search, an explicit status filter, a clear control and visible row count. The grid distinguishes entity/field, value, availability status and structured provenance rather than mixing them.
3. Keep search offline and local to the already rendered, approved report data. Do not fetch anything or index values that the report excludes. Keep keyboard navigation and a readable fallback with JavaScript disabled. Printed open sections must include all rows, not just ones matching a screen filter.
4. Distinguish observed facts from inferred folder purpose, security observations and deployment recommendations. Retain the time/window and scope needed to understand each finding, and distinguish unassessed evidence from a clean result.
5. Verify fixed fixtures in desktop, phone-width, print and no-script views with expected keyboard focus, row counts, empty-state recovery, and restrictive Content Security Policy. Link exact browser CI evidence before calling the visual checks complete.

## Development priority

Keep the existing JSON export and schema unchanged; these controls are HTML-only and help readers reach every observation already approved for display. Do not silently drop observations to simplify the grid.

After this report delivery, prioritize work tied directly to an open module criterion. Implement the missing product behavior and write targeted tests with each change. Defer broad review, polish and unrelated optimization until the targeted module work is implemented. Track separately: implementation present, scoped evidence available, and criterion accepted. Do not turn untested or externally blocked work into rubric credit.

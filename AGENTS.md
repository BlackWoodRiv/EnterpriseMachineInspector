# EMI development rules

Use the [Master Plan](EMI-MASTER-PLAN-v1.0.0.md) for product requirements and the [Development Status and Backlog](DEVELOPMENT-STATUS.md) for task status, ownership and merge gates. Include the relevant phase, task and module ID in PRs.

## Parallel ownership

- Assign one owner per task. Keep changes in the owned module, its fixtures and related documentation. Use unique fixture names and test directories. Avoid edits to other modules for formatting or incidental cleanup.
- Coordinate shared files with one integration owner. Shared files include the collector registry/catalog, profiles, CLI, schemas, solution, CI and roadmap. Parallel contributors can build and test collectors directly before registering them.
- Use an existing isolated checkout. For multiple concurrent agents, assign disjoint files or separate branches/checkouts when available. Create worktrees only when the user requests them. Preserve changes owned by others.
- Put dependencies on the exact contract or behavior required. Use synthetic data before a live producer exists. Analysis modules consume normalized results and preserve missing coverage.

## Code and comments

- Use descriptive names, simple control flow and small methods with clear responsibilities. Keep platform calls in adapters, scan policy in orchestration and formatting in reporting. Reuse existing contracts unless a scoped design change is needed.
- Write comments for reasoning that the code cannot express directly, such as a Windows API quirk, a unit conversion, a security boundary or the reason a fallback is safe. Prefer names and types for the obvious steps. Update comments when behavior changes.
- Use XML documentation for public contracts when callers need to understand units, preconditions, cancellation, ownership or error semantics. Note the relevant official API reference for tricky native interop.
- Keep collectors read-only and offline by default. Enforce consent and resource budgets at orchestration and I/O boundaries for scoped operations. Never store credentials or private keys in output, diagnostics, fixtures or logs.
- Keep collectors isolated. Use per-scan state, deterministic IDs, explicit capability results and safe error codes. Missing data must retain its status. An unavailable collector or failed read must preserve independent work.

## Tests and verification

- Add or update tests for each changed behavior. Cover the normal path, unsupported or denied access, invalid input and cancellation where applicable. Use synthetic or sanitized fixtures. Never require secrets or a production service.
- Run the solution build and the portable fixture suite for code changes:

  ```powershell
  dotnet build EMI.slnx -c Release
  dotnet run --project tests/EMI.Tests -c Release --no-build
  ```

- For Windows adapters and packaging, run the [Windows smoke suite](tests/WindowsSmoke.ps1) against a self-contained package on Windows. Add targeted Windows integration cases for new native or ACL behavior. Exercise standard and elevated access when permissions affect results. Use disposable fixtures for anything that creates services, roles, databases or machine state.
- For collector integrations, verify individual selection and a combined scan, including partial results when one module fails. For schema/export changes, verify canonical values, integrity hashes, compatibility and safe rendering. For scoped reads, add denial and path traversal/reparse tests. For scheduling, test cancellation, timeouts and budgets.
- Report commands and actual outcomes. Distinguish passed, failed, skipped and unrun checks. A successful cross-build does not establish Windows runtime behavior.

## Markdown and delivery

- Update [DEVELOPMENT-STATUS.md](DEVELOPMENT-STATUS.md) after each integrated task with status, scope, verification and the next dependency or gate. Update [README.md](README.md) when user-facing commands, outputs or support change. Keep the Master Plan as the baseline and record architectural decisions in focused ADRs when needed.
- Keep Markdown readable in GitHub and as plain text. Use descriptive headings, relative links and fenced shell examples. Document new commands, exit codes, permissions, limits and file formats where relevant. Include reproducible steps and avoid duplicating entire specifications.
- Before completing work, review the diff, run relevant checks and document remaining limitations. Keep generated binaries, local reports, credentials and unrelated artifacts out of commits. Follow the user's repository workflow for push and release.

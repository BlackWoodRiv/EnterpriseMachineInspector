# EMI development rules

Use the [Master Plan](EMI-MASTER-PLAN-v1.0.0.md) for product requirements and the [Development Status and Backlog](DEVELOPMENT-STATUS.md) for task status, ownership and merge gates. Include the relevant phase, task and module ID in PRs.

## Parallel ownership

- Assign one owner per task. Keep changes in the owned module, its fixtures and related documentation. Use unique fixture names and test directories. Avoid edits to other modules for formatting or incidental cleanup.
- Coordinate shared files with one integration owner. Shared files include the collector registry/catalog, profiles, CLI, schemas, solution, CI and roadmap. Parallel contributors can build and test collectors directly before registering them.
- Use an existing isolated checkout. For multiple concurrent agents, assign disjoint files or separate branches/checkouts when available. Create worktrees only when the user requests them. Preserve changes owned by others.
- Put dependencies on the exact contract or behavior required. Use synthetic data before a live producer exists. Analysis modules consume normalized results and preserve missing coverage.

## Reserve, deliver and synchronize each task

1. Fetch GitHub `main` and integrate the latest changes before picking work. Check active reservations in [DEVELOPMENT-STATUS.md](DEVELOPMENT-STATUS.md) and choose an unclaimed task with a clear scope.
2. Before editing implementation files, add an active reservation with task ID, owner, start date, owned paths, shared paths that could conflict, and work other agents can proceed with. Mark its queue status `In progress`. Commit and push this reservation to `main`. A local commit alone does not reserve a task.
3. If a push is rejected because `main` advanced, fetch the remote and reconcile work without force-pushing. Recheck reservations before publishing yours. If another agent already claimed the task or a shared path, coordinate the overlap or pick independent work. Keep both agents' unrelated updates.
4. Work on one reserved task at a time. If its ownership or conflict scope grows, publish the updated reservation before editing the extra shared paths. An agent may implement an independent collector and its fixtures while a registry task is reserved, then wait to register it.
5. Verify the work on the latest integrated code. In the delivery commit, clear your active reservation, update its queue status, and add an entry with verification evidence, remaining gaps and any follow-up task. If you have to stop with unfinished work, publish a handoff that names the blocker and releases the paths other agents can use.
6. Push the delivery commit. Fetch GitHub again and confirm that the delivery is present on `main`. Integrate newer work before starting the reservation cycle for the next task.
7. Under an active development objective, start the next independent ready task after synchronization. Record blocked tasks and continue with other ready work. Ask the user only when a scope decision or external prerequisite prevents further useful progress.

## Module delivery progress

- The [master plan rubric](EMI-MASTER-PLAN-v1.0.0.md#124-module-delivery-progress) defines the menu's evidence-backed implementation percentage. Maintain the applicable module file in [the 01–20 ledger](src/EMI.Application/ModuleProgressCriteria01To20.cs) or [the 21–40 ledger](src/EMI.Application/ModuleProgressCriteria21To40.cs).
- Before editing a ledger file, include it in the reservation and coordinate with the integration owner. In the delivery commit, mark a criterion with a verified task ID from `DEVELOPMENT-STATUS.md` only if that whole criterion is delivered. A reservation, registration, partial fixture, or documentation alone must not complete a broader criterion. If the task covers a real slice, retain the unmet part explicitly with equivalent approved scope.
- Per owner direction (2026-12-12), prioritize complete implementation and portable regression coverage. Windows execution is a separate acceptance gate, not a prerequisite to recording fully implemented criteria. Record unrun or pending checks explicitly and correct any failed implementation; do not treat a partial adapter as a complete criterion or change the denominator.
- Record platform validation separately: not verified, portable fixtures, partial Windows verification, or complete Windows verification. Link exact Windows acceptance evidence and remaining gaps. Never change a percentage simply because another commit landed.
- When removing or narrowing behavior, correct the affected criterion at the same time. Renaming or splitting criteria must preserve the baseline's scope, not increase a percentage by deleting unfinished requirements.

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

# Candidate evidence index

Use one index per exact candidate. Keep the candidate package read-only during
verification. Keep public, sanitized evidence separate from restricted work
products; never publish raw machine reports or private paths. Use a disposable
Windows fixture for OS and operator checks.

## Identify the candidate

Record the Git commit, tag (if assigned), target runtime identifier, artifact
basename, size, SHA-256, .NET SDK version and producing CI run. A tag, digest or
green job alone does not establish who built the package. Obtain the expected
digest from the approved release channel; record the signing status separately.

## Link the evidence

| Gate | Link or reference to retain | Accept only if |
| --- | --- | --- |
| REL-01 compatibility | [Windows evidence matrix](release-verification.md#windows-evidence-matrix), package smoke and privilege results | Candidate SHA and package digest match; skipped cells stay open. |
| REL-02 performance | Same-host startup baseline, candidate measurement, tolerance and [comparison result](release-tools.md#compare-command-startup) | Conditions are comparable; startup measurements are not full-scan benchmarks. |
| REL-03 security | Scoped security review and output-protection checks | Reviewer, evaluated scope and open exceptions are recorded. |
| REL-04 documentation | Candidate instructions, support claims and known limits | Claims describe the verified candidate, not an earlier build. |
| REL-05 packaging | [Checksum evidence](release-tools.md#check-a-release-artifact), component and license information and signing record | Evidence describes the exact release artifacts; missing signing or inventory stays open. |
| REL-06 acceptance | [Operator decision and scenario results](release-acceptance.md#record-and-sign-off) | Decision explicitly identifies the candidate and any accepted exceptions. |

For each row, record date, status (Pass, Fail, Blocked or Not run), evidence
location and outstanding action. Keep one immutable copy of the approved index
and sanitized evidence alongside the release record. Never rewrite a signed or
approved record when a new candidate supersedes it: create a new index and
carry over only independently applicable evidence. Retain the index and its
artifacts according to the project's release-retention policy; if no policy
is established, record who owns that decision rather than assuming permanent
retention.

To verify a handoff, first compare the supplied artifact hash with the trusted
release record, then open the linked results and compare the candidate SHA and
digest. The [release verification checklist](release-verification.md) defines
the open gates. Completing this index does not close any of them by itself.

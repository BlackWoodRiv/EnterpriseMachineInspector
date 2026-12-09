# What EMI evidence proves

EMI separates observed facts from configuration, inference and verification.
Record these distinctions when reviewing a report or attaching release evidence:
successful execution, collection coverage, artifact integrity and release
acceptance are separate results.

| Evidence | Appropriate conclusion | Not established by this evidence |
| --- | --- | --- |
| Synthetic fixture | Named behavior passed with controlled inputs at that commit. | Behavior on a particular Windows build, VM or workload. |
| Hosted Windows smoke | Named runtime checks passed on that runner and package. | Full OS or privilege matrix, production support or operator acceptance. |
| Module status | The reported run was successful, partial, denied, unsupported, failed, skipped or cancelled. | A missing module ran or returned zero observations. |
| Bundle verification | The checked files agree with the recorded sizes and hashes. | Who created the report, whether it is complete, or whether the underlying machine state is still current. |
| Aggregate export | Only the documented projection was emitted. | Permission to share source data, entire reports, or linked artifacts. |
| Candidate evidence | The exact supplied files or collected outcomes meet their stated checks. | Signing, authorization or release approval. |

## Keep verification status explicit

Use **Pass** for a check that ran successfully, **Fail** for a check that ran
and did not meet its criterion, **Blocked** when a prerequisite prevented
execution, and **Not run** when no result was recorded. List the exact
candidate, environment and scope. Record skipped and conditional Windows
assertions explicitly rather than treating a green job as proof they ran.

When sharing reports, check the source classification and audience first.
Keep restricted bundles under their existing access controls. Use the
[aggregate review](report-review.md) where only status or counts are needed,
and never attach raw machine reports to public release evidence. No
credential or private-key capture is part of this workflow.

See the [release verification gates](release-verification.md) and
[acceptance evidence guide](acceptance-evidence.md).

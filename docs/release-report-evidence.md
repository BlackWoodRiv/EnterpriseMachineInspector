# Link report and acceptance evidence to a candidate

This guide complements the [candidate evidence index](candidate-evidence-index.md).
Use it to avoid attributing unrelated green jobs to the same candidate.

## Candidate reconciliation

1. Record the full Git SHA, binary digest and architecture from the trusted
   candidate record. From the package, run the disposable Windows smoke and
   record the runner OS build and privilege separately.
2. Run the synthetic report workflow on that exact SHA. Record the Ubuntu
   and Windows outcomes separately. Its verified input, private workbook,
   checksum metadata and intentionally altered input are fixture evidence:
   they do not prove that the workbook was opened in desktop Excel or that
   the HTML passed a visual or accessibility review.
3. Save the operator scenario record separately. Check the SHA and artifact
   digest against the candidate record with the [acceptance evidence validator](acceptance-evidence.md).
   An all-recorded result, including scenarios that failed, is not approval.
4. Link each result to the same candidate entry if the SHA and relevant
   digest match. If evidence references a different SHA, disclose the mismatch
   and rerun rather than copying the old result into the new record.

## Examples of previously verified scopes

- [Portable packaging and Windows scan smoke](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48228262210)
  passed for `abb1df6`. This was not an operator acceptance run.
- [Synthetic report/Excel workflow](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48228452968)
  passed on Ubuntu and Windows for `b589cf5`. It included artifact verification
  and workbook export from synthetic data, not a production report.
- [Release helper workflow](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48227778914)
  passed on Ubuntu and Windows for `1ec0c18`, validating synthetic candidate
  and acceptance records. These three example jobs do not jointly establish
  release readiness for any one candidate.

Keep raw reports private. Include only sanitized job references, candidate
identity and test scope in the evidence record. The
[release checklist](release-verification.md) still governs support claims and
release acceptance.

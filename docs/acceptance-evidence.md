# Validate candidate acceptance evidence

The [acceptance record validator](../tools/validate_acceptance_record.py) checks one UTF-8 JSON record from stdin (up to 16 KiB). It does not run operator scenarios, open the candidate artifact, or prove that a reported result occurred. Use the [operator acceptance procedure](release-acceptance.md) to collect and review the underlying evidence separately.

## Record format

Use `schema_version` 1. Include the exact 40-character lowercase Git commit SHA and the exact 64-character lowercase artifact SHA-256. Provide each scenario `UAT-01` through `UAT-05` once. The only allowed outcomes are `Pass`, `Fail`, `Blocked`, and `NotRun`; use `NotRun` instead of omitting a scenario. Do not include names, approvals, notes, private paths, or raw reports.

Save this example as `acceptance.json` only for a synthetic check. The digests below are placeholders, not release evidence.

```json
{
  "schema_version": 1,
  "candidate_sha": "1111111111111111111111111111111111111111",
  "artifact_sha256": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
  "scenarios": [
    {"id": "UAT-01", "outcome": "Pass"},
    {"id": "UAT-02", "outcome": "Pass"},
    {"id": "UAT-03", "outcome": "Fail"},
    {"id": "UAT-04", "outcome": "Blocked"},
    {"id": "UAT-05", "outcome": "NotRun"}
  ]
}
```

From the repository root in a POSIX shell:

```sh
python3 tools/validate_acceptance_record.py \
  --candidate-sha 1111111111111111111111111111111111111111 \
  --artifact-sha256 eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee \
  < acceptance.json
```

For a real candidate, supply the two expected values independently from the trusted candidate release record. The validator checks exact equality; it does not calculate the artifact digest. Check the actual files with the [candidate evidence verifier](../tools/verify_candidate_evidence.py) and follow the [release verification gates](release-verification.md).

## Output and exit codes

The example returns exit 1 and prints only counts: `{"total": 5, "pass": 2, "fail": 1, "blocked": 1, "not_run": 1}`. It does not print digests or scenario-level details.

| Exit | Meaning |
| --- | --- |
| 0 | All five cases have a recorded execution outcome (`Pass` **or** `Fail`). A complete record can contain failures. |
| 1 | Valid but incomplete: one or more cases are `Blocked` or `NotRun`. |
| 2 | Malformed record or digest mismatch; no counts are emitted. |

Even an all-`Pass` record is **not operator acceptance**. REL-06 still requires a separate explicit decision for the exact candidate and documented treatment of unresolved cases.

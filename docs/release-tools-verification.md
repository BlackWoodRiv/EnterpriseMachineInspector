# Release helper verification evidence

The [release-tool workflow](../.github/workflows/release-tools.yml) runs the Python fixture suite independently of the .NET application and Windows smoke test. Use the [helper command guide](release-tools.md) to reproduce the tools locally.

## Recorded checks

| Evidence | Immutable input | Hosted results | Coverage |
| --- | --- | --- | --- |
| [Release tools run 48221433452](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48221433452) | `bb2e345859d8ba338a01c77e5b4a6912409a64e0` | Ubuntu and Windows Server 2022 passed | Python synthetic tests after newline and file timestamp portability fixes |
| [EMI CI run 48220501211](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48220501211) | `5e89ce09aa855d879626fb403d702661519d78e9` | Portable checks and Windows smoke passed | Existing application smoke workflow including the portable package; separate from Python tooling |

These entries describe the listed commits only. For a release candidate, rerun and record the enabled workflows at the exact candidate SHA. Report failures, skipped cases and untested platforms separately. A green run does not establish support outside the runner matrix, production performance, signed provenance, or operator acceptance.

## Reproduce the portable helper checks

From the repository root with Python 3.12:

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

Record the interpreter, OS, commit and case outcomes. Apply the [release checklist](release-verification.md) and [operator acceptance form](release-acceptance.md) separately.

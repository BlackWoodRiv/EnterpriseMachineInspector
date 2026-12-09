# Module validation wave: verification evidence

This records the bounded outcomes of the [30-task wave](module-validation-wave.md), using the [development ledger](../DEVELOPMENT-STATUS.md) as the task source of truth. It is not a release approval.

| Evidence | Hosted run | What passed, and what it does not prove |
| --- | --- | --- |
| Fixed-volume discovery and native feature flags | [48252724796](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48252724796), [48256078655](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48256078655) | Exact candidate counts and four documented Boolean flags for the runner's system volume; no other volumes certified. |
| CPU package topology and cache sizes/line ranges | [48252724796](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48252724796), [48266603577](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48266603577) | Three comparable cache levels matched the independent Windows legacy runtime API on the single-group runner. CIM supplied zero usable level-and-size rows; CIM corroboration remains unavailable. |
| Report summary JSON compatibility | [48263144130](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48263144130) | The prior `--summary-only` field allowlist was preserved. Original Windows comparison and integrity rejection checks passed without loosening the test. |
| Offline dashboard keyboard coverage | [48264370718](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48264370718) | Hosted Chromium Verified report section descriptions and focus without opening module disclosures. Not formal assistive-technology or accessibility certification. |
| Synthetic worksheet typing and release helper tests | [48262695910](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48262695910), [48262696016](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48262696016) | Independent workbook ZIP/XML and Windows/Linux portable helpers only; no desktop Excel launch, signature, publication or release sign-off. |
| Recent native collector regressions | [48265710522](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48265710522), [48265956165](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48265956165), [48266159411](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48266159411), [48266416580](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48266416580) | Windows package smoke passed after the changes; that does not independently validate all new field values on all Windows configurations. |

## Implementation versus platform validation

- Ledger at `16fbc284`: **96 of 232** verified implementation criteria (41.4%). Across 40 modules, 35 are partial and 5 are not started; none is marked complete. 22 modules have scoped Windows evidence, 13 portable fixture evidence, and 5 remain unverified. These are implementation counts, not a release-readiness score.
- Portable verification at that ledger baseline: Release build with no warnings, 1,164 .NET assertions, and 86 Python tests passed. No operator acceptance or unsupported Windows editions are inferred.
- Candidate signing, release/operator acceptance, Windows edition and privilege coverage, representative IIS/database fixtures, and opening/filtering the workbook in desktop Excel remain separate. This wave did not publish a release or test the user's own machine.

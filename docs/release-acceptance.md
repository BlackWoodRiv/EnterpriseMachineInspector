# Release candidate operator acceptance

Use this form for REL-06 on a disposable Windows VM with synthetic data. This document contains no acceptance decision. The [release verification checklist](release-verification.md) lists the separate compatibility, performance, security and packaging gates.

## Candidate and environment

- Candidate tag and exact Git SHA:
- Artifact filename and SHA-256 (compare with the trusted release record):
- Windows edition/build, architecture and VM snapshot ID:
- Operator role (standard, elevated, or restricted) and test date:
- Approved scan scope and redacted evidence location:
- Exceptions approved for this candidate:

Never record credentials, raw machine reports or private paths in the release log. Report paths in commands below are placeholders for directories owned by the operator inside the disposable VM.

## Acceptance scenarios

| ID | Scenario | Expected result |
| --- | --- | --- |
| UAT-01 | Launch the trusted portable package in a clean VM. Open the interactive menu. Separately run `emi.exe modules` and `emi.exe plan --profile quick`. | Interactive navigation opens in a terminal; the scriptable commands exit successfully and show the selected scope without scanning. |
| UAT-02 | As a standard user, run a quick scan inside the approved fixture. Inspect the offline HTML and the versioned JSON. | Available modules show evidence; unavailable or inaccessible fields remain explicit. A successfully written partial report may return 1. Confirm the expected report files were produced, and check output access according to the release matrix. |
| UAT-03 | Run `emi.exe validate --report C:\EMI-UAT\intact` against an intact report. Validate a separate disposable copy after modifying a covered file. | Intact returns 0; the modified copy returns 4. Integrity does not establish who produced the report. |
| UAT-04 | Compare two intact bundles from the same authorized fixture and confirm machine identity independently before passing `--confirm-same-machine`. Repeat without the confirmation flag. | With confirmation, the comparison reports only supported stable evidence and makes coverage limits explicit. Without it, the operation must not claim a comparable trusted result. |
| UAT-05 | Repeat relevant cases with elevated and restricted access, using the procedure in the Windows evidence matrix. If a cancellable scan is still running, request cancellation once. | Access gaps do not appear as successful reads. A sustained scan that observes cancellation exits 130 and preserves available results. If the run finishes before cancellation can be tested, mark the case Not run. |

See the [command guide](../README.md) for executable syntax and the [smoke suite](../tests/WindowsSmoke.ps1) for the automated counterpart. A smoke success is not operator sign-off.

## Record and sign off

| Scenario ID | Outcome (Pass, Fail, Blocked, Not run) | Sanitized evidence and variance |
| --- | --- | --- |
| UAT-01 |  |  |
| UAT-02 |  |  |
| UAT-03 |  |  |
| UAT-04 |  |  |
| UAT-05 |  |  |

- Open failures, blocked or unrun cases and approved exceptions:
- Decision (Accept, Reject, Defer):
- Approving owner and date:

Do not mark REL-06 complete without an explicit decision for the exact candidate and documented treatment of unresolved cases.

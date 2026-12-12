# Compare candidate component evidence

Use this procedure for REL-05 alongside the [candidate evidence index](candidate-evidence-index.md).
Run from the root of the candidate checkout with Python 3.9 or later. Supply
only files in a disposable, local directory; do not capture production reports
or credentials in a release record.

## Prepare and verify one candidate

1. Export a dependency inventory from the candidate's explicitly produced
   `dotnet package list` JSON using [the inventory helper](../tools/export_dependency_inventory.py).
2. Pass the normalized inventory to [the component exporter](../tools/export_candidate_components.py)
   with the exact candidate version. The inventory helper emits schema 1.
   An independently supplied schema-2 inventory can instead include one
   `license` object per package: `{"status":"declared","id":"MIT"}`, or a
   status of `missing`, `not-collected`, `access-denied`, or `unsupported`
   without an ID. The exporter accepts a bounded SPDX ID subset and rejects
   contradictory or unrecognized declarations; it does not fetch license data.
3. Place the resulting `components.json` beside the candidate binary. Create a
   manifest of the exact approved set, including that component file:

   ```bash
   python tools/candidate_checksums.py create --directory artifacts/win-x64 emi.exe components.json > artifacts/win-x64/checksums.json
   python tools/verify_candidate_evidence.py --directory artifacts/win-x64 --manifest checksums.json --components components.json --candidate-version 0.1.0-rc.1 emi.exe components.json
   ```

Record the candidate SHA, exact package digest, evidence digest, tool output
and signing status separately. The verifier checks regular-file content and
the canonical component format against the expected version; it does not
inspect the executable, authenticate the manifest, determine component
completeness or approve the release. Both canonical inventory profiles are
supported by the verifier. For a known schema-2 candidate, explicitly require
`--inventory-schema 2` to prevent accepting a schema-1 projection in its place.
The verifier reconstructs the canonical projection, checks license coverage
counts, provenance and exact allowed fields, and rejects dangling or invented
dependency edges. This is EMI-profile validation, not validation against the
full official CycloneDX schema. The offline pinned schema approval and
product exporter described in [the SBOM proposal](sbom-approval-proposal.md)
remain separate.

## Compare two verified evidence sets

Copy the two component files to distinct paths under your working directory
after independently checking each against its candidate record.

```bash
python tools/compare_candidate_components.py --baseline scratch/baseline-components.json --current scratch/current-components.json
```

Add `--counts-only` for aggregate totals without package identifiers, version
labels, or paths. It counts distinct package names and package/version pairs,
and reports added and removed packages and changed or unchanged version sets.
It validates both inputs just like the detailed mode; counts are not a trust or
release-readiness claim.

The report lists added and removed NuGet IDs and changes to resolved version
sets. A package moving from direct to transitive use with no version change
is not reported. A clean comparison is not proof of matching binaries,
licenses, dependencies, security posture or signatures. If individual package
changes matter to the release, review the candidate's source and actual build
evidence. Compare the final artifact digest against a trusted release record
and validate any signing evidence through the project's release process.

Both tools return 0 for a successful check (even when component comparison
finds changes). The verifier returns 1 for an evidence mismatch and 2 for
invalid or inaccessible inputs; the comparator returns 2 when it cannot read
or validate its inputs. Keep invalid results and unsigned status explicit.
See the [release verification gates](release-verification.md).

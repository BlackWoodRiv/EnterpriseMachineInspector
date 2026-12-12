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
dependency edges. This is EMI-profile validation. To additionally validate
the document against the pinned official CycloneDX 1.6 JSON Schema, install
the optional validation dependency in the intended environment in advance
(`jsonschema==4.25.1` is used in the dedicated CI) and run:

```bash
python tools/validate_candidate_sbom_schema.py --candidate-version 0.1.0-rc.1 --inventory-schema 2 < artifacts/win-x64/components.json
```

Omit the profile flag for a canonical schema-1 or schema-2 document when
the expected input profile is unknown. The helper verifies the exact
[upstream 1.6.1 schema bundle](../schemas/cyclonedx/1.6.1/README.md)
by SHA-256, resolves all references locally, and requires both canonical
EMI profile and official schema validation. An unavailable validator,
tampered bundle, invalid input or schema mismatch returns 2, without
echoing source data. Dependency installation is separate from offline
validation. Schema validation is not binary, license, relationship or
release acceptance. The bounded product workflow implements [the SBOM contract](sbom-approval-proposal.md); live source completeness and released binary acceptance remain separate.

## Explicit partial dependency graph (inventory profile 3)

Profile 3 uses the same package rows as profile 2 and a required `edges`
array. It accepts up to 512 components and 2,048 directed edges. Each edge
has exactly `from`, `to` and `source` fields, with normalized package URLs
or the root `emi:candidate` as the source reference and an included package
URL as the target. Source evidence is explicitly supplied as `declared`,
`observed` or `both`; none of these labels verifies the underlying evidence.
Duplicate pairs, self-edges, dangling references and other source labels
are rejected. An omitted edge means unknown, not absent. Profile 3 also
accepts a supplied license coverage status of `conflicting` without any
license ID; it does not independently establish a conflict.

Use `--inventory-schema 3` in the checksum and official schema validators
when this profile is expected. Both validators reconstruct the graph and
coverage from the canonical projection and reject inconsistent fields.
The comparator still compares package version sets only. This is a
synthetic/supplied-data projection, not live dependency discovery,
complete graph coverage or final product acceptance.

## Reconcile supplied license declarations (profile 3)

A profile-3 package can replace its single `license` object with
`license_sources`: a list of one to three source records. Each record
has a unique source label (`package-metadata`, `lock-metadata`, or
`supplied-review`), a coverage status, and an allowlisted SPDX ID only
when the status is `declared`. These labels describe supplied evidence,
not independently authenticated or collected sources.

Two different declared IDs produce `conflicting` coverage and no resolved
CycloneDX license. Identical declared IDs agree; one declaration with
missing or inaccessible peers is still a supplied declaration, not a
verified license. If no declaration exists, the summary retains
unsupported, access-denied, missing or not-collected coverage (in that
order, with missing used only when all supplied records are missing).
Individual source states are retained in canonical properties. Duplicate
source labels, unknown fields, contradictory IDs and mixed license
representations are rejected. The canonical verifier recomputes this
result from the source records, including the license totals.

This feature does not read package files, authenticate source labels,
resolve SPDX expressions, or certify legal compliance.

## Native CLI: supplied NuGet lock artifact

The product CLI projects one explicitly supplied NuGet lock target into
canonical profile 3 without starting a scan or invoking Python:

```bash
emi export-sbom --candidate-version 0.1.0 --nuget-lock-stdin < packages.lock.json > components.json
python tools/validate_candidate_sbom_schema.py --candidate-version 0.1.0 --inventory-schema 3 < components.json
```

The input is capped at 1 MiB, with a five-second cooperative input
deadline. Only a single target is supported; multi-target artifacts,
invalid identities and graph limits fail closed. The existing lock parser
supplies declared direct roles and dependency references within the target.
Unresolved references are omitted and graph coverage remains unknown;
licenses are explicitly not collected. This is not a binary SBOM or a
complete dependency graph. No file discovery, network request, restore
or dependency installation occurs in the command. Exit code 0 indicates
successful projection, 2 invalid or unsupported input, and 4 unavailable
input/output. Independent offline schema verification remains a separate
step. Portable CI validates actual CLI bytes with the pinned schema, checks
canonical parity with the normalized profile-3 exporter and verifies a
conflicting-license source case. For explicitly supplied license metadata,
use the normalized inventory exporter described above; the lock command
itself does not infer a license.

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

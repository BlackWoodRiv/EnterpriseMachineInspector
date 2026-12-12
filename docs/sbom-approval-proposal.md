# CycloneDX implementation contract for MOD-G53

Status: **implemented for bounded supplied evidence; final release acceptance remains open**. Following the owner's instruction to complete implementation without waiting for Windows acceptance, the existing pinned CycloneDX 1.6 contract is the implementation baseline; no wider live acquisition is implied. The master plan specifies CycloneDX JSON. For the first EMI export, pin [CycloneDX 1.6 JSON](https://cyclonedx.org/docs/1.6/json/) and [its published schema](https://cyclonedx.org/schema/bom-1.6.schema.json) rather than silently tracking latest. Record the approved schema bytes and hashes, including referenced schemas, before offline validation. This is a package-evidence export, not attestation, a Windows inventory dump or release signing.

## Bounded contract

- Generate JSON with the version and format set explicitly. Build the first acceptance samples solely from typed synthetic package evidence. Permit at most 512 approved components and 2,048 directed relationships; fail closed on invalid identities or exceeded limits.
- Use deterministic opaque BOM references and allowlisted package name, ecosystem, type and declared version metadata. No machine paths, credentials, connection strings or environment values. Do not equate an assembly version with a package version, or a declaration with execution.
- Emit only approved dependency edges whose references resolve to the component list. Preserve source evidence and the difference between declared and observed coverage in a bounded companion evidence record. Do not treat unknown relationships as absence or add non-schema fields.
- Export approved SPDX license IDs only when supported by explicit evidence. Report unknown or conflicting license evidence separately as coverage; do not infer a license or mark the package legally compliant.
- Bind any future candidate report to its exact source revision and package digest. Record verification failures, omitted scope and whether inputs were synthetic.

## Acceptance before claiming MOD-G53

1. Confirm or change the proposed 1.6 schema and allowed inputs. Record the schema and referenced documents as an exact offline set; no runtime network or external resolver.
2. Run deterministic synthetic JSON validation against the exact approved schema and verify stable component/relation references and recorded license/relationship coverage.
3. Reject duplicate or dangling references, malformed and oversized inputs, unsupported schema versions and credential/path fields in output. Validate a missing-license and a conflicting-source fixture.
4. Only then enable the scoped exporter, run confirmed CLI/hosted tests, and record exact evidence. This proposal alone neither completes the task nor provides release acceptance.

See [remaining Wave G prerequisites](module-completion-wave-g-open-gates.md) and [release verification](release-verification.md).

## Implementation closure (15.6)

The native `export-sbom` command, normalized profile-3 inventory exporter, canonical verifier and digest-pinned official 1.6.1 schema validator together implement this bounded contract. Portable CI now validates the actual console output, compares its graph with the independent exporter, and exercises conflicting supplied license sources. See [component evidence](component-evidence.md). Runtime source completeness, released binary binding and signing remain separate acceptance work. New portable CI checks are pending at delivery.

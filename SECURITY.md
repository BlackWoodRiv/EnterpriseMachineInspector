# Security policy

Enterprise Machine Inspector is an alpha Windows inventory tool. The current development branch is the place to verify a suspected issue. No enterprise release or support commitment is implied by a pre-release build.

## Report privately

Open the repository's [Security tab](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/security) and use GitHub's private vulnerability reporting option. Do not file a public issue or post a real scan bundle, credentials, private keys, internal file paths, or customer data.

Include the version and source commit if known, the affected module or command, the expected and observed behavior, and the smallest reproducible case using synthetic or redacted input. Mention which platform and permission level were used. Do not test against systems or data you are not authorized to use.

## Protect inventory output

Read-only collection does not make an inventory report public. Keep report folders and exports under your control; inspect their classification and contents before sharing. Integrity checks detect changed files, not the identity of the author. See the [security and quality notes](docs/security-and-quality.md) and [operating evidence boundaries](docs/evidence-boundaries.md).

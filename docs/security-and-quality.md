# Security and quality setup

See the [repository security overview](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/security) for active findings and the [security policy](../SECURITY.md) for private disclosure.

| Capability | Verified setup |
| --- | --- |
| CodeQL code scanning | GitHub default setup enabled. The [first run](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48268435050) completed analysis for C#, Python, JavaScript/TypeScript and Actions. This does not certify vulnerability absence. |
| Dependency graph and Dependabot | Graph, alerts, grouped security updates and security updates enabled. The [initial test dependency graph job](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48268338039) passed. The repository requests low-volume weekly version updates for Actions and test Python dependencies; any PR still needs normal review and tests. |
| Secret scanning and push protection | Already enabled, verified in repository settings, and left unchanged. Never use a real secret to test push protection. |
| Private vulnerability reports | Enabled in GitHub; [SECURITY.md](../SECURITY.md) describes the private route and safe reproduction information. |
| GitHub Code Quality | Separate from CodeQL security scanning. Its repository control was not available here; GitHub lists it for [Team or Enterprise Cloud](https://docs.github.com/en/code-security/how-tos/maintain-quality-code/enable-code-quality). No plan changes, AI-credit features or policy-enforcement changes were made. |

Existing quality checks remain in place: [CI workflow audit](ci-workflow-audit.md), [hosted package/browser evidence](module-validation-evidence.md), and [read-only and release limits](release-verification.md). A green check does not authorize deployment or stand in for deployment acceptance.

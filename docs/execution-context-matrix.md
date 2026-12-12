# Execution context acceptance matrix (01.3)

The console project declares `asInvoker` and `uiAccess=false` in its application manifest. It does not request automatic elevation. An existing account may have permissions unavailable to another account. The scanner must not create accounts, impersonate users, adjust privileges or request elevation to complete a scan.

## Operator verification

Use a disposable, authorized Windows environment and a built self-contained executable. Supply an existing private writable output directory. In each already established context, independently run:

```powershell
pwsh -NoProfile -File tests/WindowsExecutionContextMatrix.ps1 -Executable C:\EMI\emi.exe -OutputRoot C:\EMI-Private -ExpectedContext Standard
```

| Context | Change only the ExpectedContext parameter | Expected |
| --- | --- | --- |
| Standard interactive user | Standard | Non-admin, non-elevated token |
| Existing elevated administrator | Elevated | Admin, elevated token |
| Existing built-in service account | BuiltinService | Reported administrator role agrees with caller; no universal assumption about elevation type |

The service scenario covers the three built-in Windows service identities only. A custom service identity requires a separately approved scenario. Do not start services or change accounts to satisfy the matrix using this script. The packaged executable's embedded manifest is checked by the Windows CI package test below. The operator must independently observe that no UAC prompt or elevation request occurs. The script runs only module 01 and does not print caller identity, SID or output path. Reports remain in the supplied private directory for operator review; remove them according to the test environment's retention policy.

Record actual outcomes for all three contexts and the package manifest before claiming native acceptance. Portable XML checks and synthetic token projections are not proof of actual Windows execution or service identity. At delivery these native runs remain pending.

## Packaged executable check

On the Windows build runner, `tests/WindowsApplicationManifestSmoke.ps1` extracts resource 1 from the published executable with the Windows SDK manifest utility and validates the actual embedded requested execution level and UI access flag. It never launches or modifies the executable. CI runs this check on the single-file win-x64 package. An operator may run the same check with an explicit trusted manifest-tool path.

Implementation accounting is separate from native acceptance: the source manifest, synthetic token tests, repeatable account-context probe and package inspection test deliver criterion 01.3. Actual execution under each of the three accounts and observation of UAC behavior remain open acceptance evidence. The platform validation remains scoped Windows, not full Windows.

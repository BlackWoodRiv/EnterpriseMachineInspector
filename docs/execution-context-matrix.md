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

The service scenario covers the three built-in Windows service identities only. A custom service identity requires a separately approved scenario. Do not start services or change accounts to satisfy the matrix using this script. The operator must independently verify the packaged executable's embedded manifest and that no UAC prompt or elevation request occurs. The script runs only module 01 and does not print caller identity, SID or output path. Reports remain in the supplied private directory for operator review; remove them according to the test environment's retention policy.

Record actual outcomes for all three contexts and the package manifest before claiming native acceptance. Portable XML checks and synthetic token projections are not proof of actual Windows execution or service identity. At delivery these native runs remain pending.

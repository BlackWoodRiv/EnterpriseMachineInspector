using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

if (!OperatingSystem.IsWindows() ||
    !string.Equals(Environment.GetEnvironmentVariable("GITHUB_ACTIONS"), "true", StringComparison.Ordinal) ||
    !string.Equals(Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT"), "github-hosted", StringComparison.Ordinal))
    throw new InvalidOperationException("Run the native Startup fixture only on disposable hosted Windows.");

var root = Directory.CreateTempSubdirectory("emi-startup-fixture-");
try
{
    var userRoot = root.CreateSubdirectory("synthetic-user");
    var machineRoot = root.CreateSubdirectory("synthetic-machine");
    foreach (var name in new[] { "placeholder.lnk", "placeholder.txt" })
    {
        using var empty = File.Open(Path.Combine(userRoot.FullName, name), FileMode.CreateNew, FileAccess.Write, FileShare.None);
    }
    using (File.Open(Path.Combine(machineRoot.FullName, "placeholder.url"), FileMode.CreateNew, FileAccess.Write, FileShare.None)) { }
    var child = userRoot.CreateSubdirectory("nested");
    using (File.Open(Path.Combine(child.FullName, "not-inspected.url"), FileMode.CreateNew, FileAccess.Write, FileShare.None)) { }

    var clock = TimeProvider.System;
    var now = clock.GetUtcNow();
    var scanId = Guid.NewGuid();
    const int limit = 8;
    var userRequest = WindowsStartupMetadataReader.CreateRequest(scanId, StartupFolderScope.CurrentUser, userRoot.FullName, limit);
    var machineRequest = WindowsStartupMetadataReader.CreateRequest(scanId, StartupFolderScope.Machine, machineRoot.FullName, limit);
    var consent = new ScanOperationConsent(scanId, [
        new OperationApproval(Guid.NewGuid(), userRequest.Scope, userRequest.Budget, now, now.AddMinutes(5)),
        new OperationApproval(Guid.NewGuid(), machineRequest.Scope, machineRequest.Budget, now, now.AddMinutes(5))
    ], clock);

    var wrongScope = WindowsStartupMetadataReader.Read(consent, scanId, StartupFolderScope.Machine,
        userRoot.FullName, limit, default);
    if (wrongScope is not { Audit.Decision: OperationConsentResult.RequiresConsent, Summary: null })
        throw new InvalidOperationException("A scope substitution must not reveal fixture metadata.");
    var user = WindowsStartupMetadataReader.Read(consent, scanId, StartupFolderScope.CurrentUser, userRoot.FullName, limit, default);
    var machine = WindowsStartupMetadataReader.Read(consent, scanId, StartupFolderScope.Machine, machineRoot.FullName, limit, default);
    if (user is not { Audit.Decision: OperationConsentResult.Approved, Summary:
            { Scope: StartupFolderScope.CurrentUser, EntriesObserved: 3, ShortcutFiles: 1,
                InternetShortcutFiles: 0, OtherFiles: 1, Directories: 1, EntryLimitReached: false } } ||
        machine is not { Audit.Decision: OperationConsentResult.Approved, Summary:
            { Scope: StartupFolderScope.Machine, EntriesObserved: 1, ShortcutFiles: 0, InternetShortcutFiles: 1 } })
        throw new InvalidOperationException("Approved Startup metadata did not preserve the separate bounded scopes.");

    Console.WriteLine("Disposable Windows Startup scopes verified without reading contents or executing entries.");
}
finally
{
    root.Delete(recursive: true);
}

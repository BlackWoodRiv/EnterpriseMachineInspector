using System.Reflection;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using EMI.Reporting;

bool isTerminal = !Console.IsInputRedirected && !Console.IsOutputRedirected;
if (args is ["menu"] || (args.Length == 0 && isTerminal))
{
    if (!isTerminal)
    {
        Console.Error.WriteLine("The menu requires an interactive console. Run emi --help for scriptable commands.");
        return 2;
    }

    return await ConsoleMenu.RunAsync(RunCommandAsync);
}
return await RunCommandAsync(args, false);

static async Task<int> RunCommandAsync(string[] args, bool interactive)
{
    const string help = """
    Enterprise Machine Inspector 0.1.0

      emi menu
      emi modules [--profile NAME]
      emi plan [--profile NAME | --module ID ...]
      emi scan [--profile NAME | --module ID ...] [--output EXISTING_LOCAL_DIRECTORY] [--dry-run]
      emi scan --module 11 --iis-folder LOCAL_DIRECTORY [--iis-neighbor LOCAL_DIRECTORY ...] [--iis-peer-parent LOCAL_DIRECTORY] [--iis-topology-stdin] --confirm-iis-metadata [--confirm-iis-config-content] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 02 --confirm-os-identity [--os-servicing-channel ga|ltsc|unknown] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 18 --confirm-application-events --event-level 1|2|3|4|5 [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 26 --confirm-driver-packages [--present-devices [--include-device-identifiers]] [--include-driver-signers] [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 02 --confirm-os-posture [--os-recovery-config enabled|disabled] [--os-recovery-availability available|unavailable] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 19 --identity-folder LOCAL_FOLDER --identity-file EXACT_FILE --identity-file EXACT_FILE --confirm-file-identity [--confirm-file-hash] [--confirm-file-parser] [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 16 --log-source-folder LOCAL_FOLDER --log-source-file RELATIVE_FILE --log-source-kind configured|framework|rolled --confirm-log-source-metadata [--log-config-stdin json|xml] [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 16 --log-source-folder LOCAL_FOLDER --log-source-kind configured|framework|rolled --discover-log-sources --confirm-log-source-metadata [--log-config-stdin json|xml] [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 29 --confirm-local-docker [--docker-config-evidence-stdin] [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 22 --confirm-platform-posture [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 27 --confirm-winrm-metadata [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 14 --confirm-local-sql-registrations [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 14 --db-file-root LOCAL_DIRECTORY --db-file EXACT_FILENAME --confirm-db-file-metadata [--db-app-associations-stdin] [--dry-run]
      emi scan --module 10 --process-id N --process-start-utc UTC_TIMESTAMP --confirm-process-identity [--dry-run]
      emi scan --module 06 --confirm-local-endpoint-tables [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 06 --confirm-current-user-vpn [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 06 --confirm-local-rdp-policy [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 06 --confirm-current-user-proxy [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 08 --confirm-windows-features [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 08 --portable-app-root LOCAL_DIRECTORY --portable-app-marker NAME.exe --confirm-portable-app-markers [--dry-run]
      emi scan --module 08 --confirm-appx-current-user [--dry-run] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 28 --confirm-wsl-metadata [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 28 --confirm-hyperv-metadata [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --module 19 --data-root LOCAL_DRIVE_OR_DIRECTORY [--data-root LOCAL_DIRECTORY ...] --confirm-data-metadata [--data-max-entries N] [--data-max-depth N] [--data-max-seconds N] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --profile full --data-root LOCAL_DRIVE_OR_DIRECTORY [--data-root LOCAL_DIRECTORY ...] --confirm-data-metadata [--data-config-stdin json|xml|text] [--output EXISTING_LOCAL_DIRECTORY]
      emi scan --profile full --data-config-folder LOCAL_PROJECT_FOLDER --data-config-file EXACT_FILE --confirm-data-config-files
      emi inspect-supplied-inventory --module 06|08|09|10|14|29
      emi inspect-supplied-inventory --module 10 --format html
      emi inspect-msix-manifest
      emi inspect-config --format json|xml|text [--output EXISTING_LOCAL_DIRECTORY]
      emi inspect-config --list-rules
      emi export-sbom --candidate-version VERSION --nuget-lock-stdin
      emi validate --report DIRECTORY
      emi validate-workbook --export DIRECTORY
      emi review --report DIRECTORY [--format json|coverage-csv|coverage-text|coverage-ndjson]
      emi review --report DIRECTORY --format coverage-xlsx|coverage-hardware-xlsx --output EXISTING_LOCAL_DIRECTORY
      emi compare --baseline DIRECTORY --current DIRECTORY --confirm-same-machine [--summary-only]
      emi permissions [--json]
      emi permissions --capabilities   (JSON; does not authorize scoped operations)
      emi version [--json]

    Scans collect local Windows metadata only. Reports are written to a new private directory
    beside the executable by default. Use scan --output to choose another existing local directory.
    Plan and dry-run print the selected scope without reading Windows inventory.
    Use --module ID for a custom selection.
    With --iis-topology-stdin and explicit approved IIS folders, add --module 12 to include declared application placements.
    Profiles select modules. They do not enable additional collection permissions.
    """;

    if (args.Length == 0 || args is ["--help"] or ["-h"])
    {
        Console.WriteLine(help);
        Console.WriteLine($"Profiles: {string.Join(", ", Catalog.NamedProfiles)}.");
        return 0;
    }
    if (args[0] == "version")
    {
        if (args is ["version"])
        {
            Console.WriteLine("0.1.0");
            return 0;
        }

        if (args is not ["version", "--json"])
            return InvalidArguments();

        string? informationalVersion = Assembly.GetExecutingAssembly()
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        string? lastPart = informationalVersion?.Split('+', '.').LastOrDefault();
        // SDK source-revision metadata may be omitted in a source archive.
        // Never expose arbitrary build metadata or guess a revision.
        bool hasBuildMetadata = informationalVersion?.Contains('+') == true;
        string? sourceCommit = hasBuildMetadata && lastPart is { Length: 40 } && lastPart.All(Uri.IsHexDigit)
            ? lastPart.ToLowerInvariant() : null;
        Console.WriteLine(JsonSerializer.Serialize(new { Version = "0.1.0", SourceCommit = sourceCommit },
            ReportWriter.Json));
        return 0;
    }

    if (args[0] == "validate")
    {
        if (args is not ["validate", "--report", var reportPath] || string.IsNullOrWhiteSpace(reportPath))
            return InvalidArguments();

        ReportValidation validation;
        try
        {
            validation = ReportValidator.Validate(ReportDirectory(reportPath));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
            System.Security.SecurityException or NotSupportedException)
        {
            validation = new ReportValidation(false, "InvalidReportDirectory");
        }
        Console.WriteLine(interactive ? $"Report integrity: {validation.Code}" :
            JsonSerializer.Serialize(validation, ReportWriter.Json));
        return validation.Valid ? 0 : 4;
    }

    if (args[0] == "validate-workbook")
    {
        if (args is not ["validate-workbook", "--export", var exportPath] ||
            string.IsNullOrWhiteSpace(exportPath) || exportPath.StartsWith("--", StringComparison.Ordinal))
            return InvalidArguments();

        return ValidateWorkbook(exportPath);
    }

    if (args[0] == "review")
        return ReviewReport(args);

    if (args[0] == "compare")
        return CompareReports(args);

    if (args[0] == "inspect-supplied-inventory")
        return await InspectSuppliedInventoryAsync(args);

    if (args[0] == "inspect-msix-manifest")
        return await InspectMsixManifestAsync(args);

    if (args[0] == "inspect-config")
        return await InspectConfigurationAsync(args);

    if (args[0] == "export-sbom")
        return await ExportSbomAsync(args);

    string command = args[0];
    var registry = new CollectorRegistry(WindowsInventory.CreateCollectors());
    bool summarizeCapabilities = args is ["permissions", "--capabilities"];
    if (command == "permissions" && args.Length <= 2 && (args.Length == 1 || args[1] == "--json" || summarizeCapabilities))
    {
        if (!OperatingSystem.IsWindows())
        {
            if (summarizeCapabilities)
            {
                Console.WriteLine(JsonSerializer.Serialize(ExecutionCapabilitySummary.Create(false), ReportWriter.Json));
                return 5;
            }
            return UnsupportedPlatform();
        }
        var descriptor = Catalog.All.Single(module => module.Id == "01");
        var report = await new Scanner(registry, TimeProvider.System).ScanAsync(
            MachineId(), "permissions", [descriptor], default);
        var context = report.Runs[0].Result;
        if (summarizeCapabilities)
        {
            var summary = ExecutionCapabilitySummary.Create(true, context);
            Console.WriteLine(JsonSerializer.Serialize(summary, ReportWriter.Json));
            return !summary.PlatformSupported ? 5 : report.Status == RunStatus.Success ? 0 : 1;
        }
        if (interactive)
        {
            foreach (var observation in context.Observations)
                Console.WriteLine($"{observation.Field}: {observation.Value ?? observation.ValueStatus}");
            Console.WriteLine(context.Coverage);
        }
        else
        {
            Console.WriteLine(JsonSerializer.Serialize(context, ReportWriter.Json));
        }
        return report.Status == RunStatus.Success ? 0 : 1;
    }

    if (command is not ("scan" or "plan" or "modules"))
        return InvalidArguments();

    string? profile = null;
    string? output = null;
    bool dryRun = false;
    var modules = new List<string>();
    var iisFolders = new List<IisMetadataFolder>();
    bool confirmIisMetadata = false;
    bool confirmIisContent = false;
    bool iisTopologyStdin = false;
    var dataRoots = new List<string>();
    bool confirmDataMetadata = false;
    int? dataMaxEntries = null, dataMaxDepth = null, dataMaxSeconds = null;
    bool confirmOsIdentity = false, confirmOsPosture = false;
    bool applicationEvents = false;
    int eventLevel = 0;
    bool confirmDriverPackages = false, presentDevices = false, includeDeviceIdentifiers = false, includeDriverSigners = false;
    bool dockerConfigEvidenceStdin = false;
    bool confirmDatabaseFiles = false, confirmSqlRegistrations = false, databaseAssociationsStdin = false;
    string? databaseFileRoot = null;
    var databaseFiles = new List<string>();
    bool confirmProcessIdentity = false;
    int? scopedProcessId = null;
    DateTimeOffset? scopedProcessStart = null;
    bool confirmLocalEndpointTables = false;
    bool confirmCurrentUserProxy = false, confirmLocalRdpPolicy = false, confirmCurrentUserVpn = false;
    bool confirmAppxCurrentUser = false, confirmPortableMarkers = false;
    string? portableMarkerRoot = null;
    var portableMarkers = new List<string>();
    bool confirmWindowsFeatures = false, confirmWinRmMetadata = false, confirmPlatformPosture = false, confirmLocalDocker = false;
    bool? osRecoveryConfigured = null;
    RecoveryAvailability? osRecoveryAvailability = null;
    WindowsClientChannel? osServicingChannel = null;
    bool confirmWslMetadata = false;
    bool confirmHyperVMetadata = false;
    InferenceInput? dataConfigurationFormat = null;
    var projects = new List<string>();
    var suppliedFilePaths = new List<string>();
    var contentFolders = new List<string>();
    string? identityFolder = null;
    var identityPaths = new List<string>();
    bool confirmFileIdentity = false, confirmFileHash = false, confirmFileParser = false;
    bool confirmConfigurationFiles = false;
    string? logSourceFolder = null, logSourceFile = null;
    ApplicationLogSourceKind? logSourceKind = null;
    LogConfigurationFormat? logConfigFormat = null;
    bool confirmLogSourceMetadata = false, discoverLogSources = false;
    for (int i = 1; i < args.Length; i++)
    {
        switch (args[i])
        {
            case "--profile" when profile is null && i + 1 < args.Length:
                profile = args[++i].ToLowerInvariant();
                break;
            case "--module" when command != "modules" && i + 1 < args.Length:
                modules.Add(args[++i]);
                break;
            case "--output" when command == "scan" && output is null && i + 1 < args.Length:
                output = args[++i];
                break;
            case "--iis-folder" or "--iis-neighbor" or "--iis-peer-parent" when command == "scan" && i + 1 < args.Length:
                var role = args[i] switch
                {
                    "--iis-folder" => IisMetadataFolderRole.ApplicationRoot,
                    "--iis-peer-parent" => IisMetadataFolderRole.SeparatelyApprovedPeerParent,
                    _ => IisMetadataFolderRole.SeparatelyApprovedNeighbor
                };
                if (iisFolders.Count >= WindowsIisFolderMetadataReader.MaximumFolders ||
                    !WindowsIisFolderMetadataReader.TryNormalize(args[++i], out var root) ||
                    iisFolders.Any(folder => string.Equals(folder.Path, root, StringComparison.OrdinalIgnoreCase)))
                    return InvalidArguments();
                iisFolders.Add(new(root, role));
                break;
            case "--confirm-iis-metadata" when command == "scan" && !confirmIisMetadata:
                confirmIisMetadata = true;
                break;
            case "--iis-topology-stdin" when command == "scan" && !iisTopologyStdin:
                iisTopologyStdin = true;
                break;
            case "--confirm-iis-config-content" when command == "scan" && !confirmIisContent:
                confirmIisContent = true;
                break;
            case "--data-root" when command == "scan" && i + 1 < args.Length:
                if (dataRoots.Count >= WindowsDataMetadataInventory.MaximumRoots ||
                    !WindowsDataMetadataInventory.TryNormalizeRoot(args[++i], out var dataRoot) ||
                    dataRoots.Any(existing => existing.Equals(dataRoot, StringComparison.OrdinalIgnoreCase) ||
                        existing.StartsWith(dataRoot.EndsWith('\\') ? dataRoot : dataRoot + "\\", StringComparison.OrdinalIgnoreCase) ||
                        dataRoot.StartsWith(existing.EndsWith('\\') ? existing : existing + "\\", StringComparison.OrdinalIgnoreCase)))
                    return InvalidArguments();
                dataRoots.Add(dataRoot);
                break;
            case "--interactive-project" when interactive && command == "scan" && i + 1 < args.Length:
                var projectPath = args[++i];
                if (!WindowsDataMetadataInventory.TryNormalizeRoot(projectPath, out var normalizedProject) ||
                    !DataDrivePicker.TryAdd(normalizedProject, [], projects)) return InvalidArguments();
                break;
            case "--log-source-folder" when command == "scan" && logSourceFolder is null && i + 1 < args.Length:
                logSourceFolder = args[++i];
                break;
            case "--log-source-file" when command == "scan" && logSourceFile is null && i + 1 < args.Length:
                logSourceFile = args[++i];
                break;
            case "--log-source-kind" when command == "scan" && logSourceKind is null && i + 1 < args.Length:
                logSourceKind = args[++i] switch
                {
                    "configured" => ApplicationLogSourceKind.Configured,
                    "framework" => ApplicationLogSourceKind.Framework,
                    "rolled" => ApplicationLogSourceKind.Rolled,
                    _ => null
                };
                if (logSourceKind is null) return InvalidArguments();
                break;
            case "--log-config-stdin" when command == "scan" && logConfigFormat is null && i + 1 < args.Length:
                logConfigFormat = args[++i] switch
                {
                    "json" => LogConfigurationFormat.Json,
                    "xml" => LogConfigurationFormat.Xml,
                    _ => null
                };
                if (logConfigFormat is null) return InvalidArguments();
                break;
            case "--discover-log-sources" when command == "scan" && !discoverLogSources:
                discoverLogSources = true;
                break;
            case "--confirm-log-source-metadata" when command == "scan" && !confirmLogSourceMetadata:
                confirmLogSourceMetadata = true;
                break;
            case "--identity-folder" when command == "scan" && identityFolder is null && i + 1 < args.Length:
                if (!WindowsDataMetadataInventory.TryNormalizeRoot(args[++i], out var identityRoot) ||
                    identityRoot.Length <= 3) return InvalidArguments();
                identityFolder = identityRoot;
                break;
            case "--identity-file" when command == "scan" && identityPaths.Count < 2 && i + 1 < args.Length:
                identityPaths.Add(args[++i]);
                break;
            case "--confirm-file-hash" when command == "scan" && !confirmFileHash:
                confirmFileHash = true;
                break;
            case "--confirm-file-parser" when command == "scan" && !confirmFileParser:
                confirmFileParser = true;
                break;
            case "--confirm-file-identity" when command == "scan" && !confirmFileIdentity:
                confirmFileIdentity = true;
                break;
            case "--data-config-folder" when command == "scan" && i + 1 < args.Length &&
                    contentFolders.Count < WindowsExplicitDataText.MaximumFolders:
                if (!WindowsDataMetadataInventory.TryNormalizeRoot(args[++i], out var folderScope) ||
                    folderScope.Length <= 3 || contentFolders.Contains(folderScope, StringComparer.OrdinalIgnoreCase))
                    return InvalidArguments();
                contentFolders.Add(folderScope);
                break;
            case "--data-config-file" when command == "scan" && i + 1 < args.Length &&
                    suppliedFilePaths.Count < WindowsExplicitDataText.MaximumFiles:
                suppliedFilePaths.Add(args[++i]);
                break;
            case "--confirm-data-config-files" when command == "scan" && !confirmConfigurationFiles:
                confirmConfigurationFiles = true;
                break;
            case "--data-config-stdin" when command == "scan" && dataConfigurationFormat is null && i + 1 < args.Length:
                dataConfigurationFormat = ParseInferenceInput(args[++i]);
                if (dataConfigurationFormat is null) return InvalidArguments();
                break;
            case "--data-max-entries" when command == "scan" && dataMaxEntries is null && i + 1 < args.Length:
                if (!TryPositiveBudget(args[++i], WindowsDataMetadataInventory.MaximumEntries, out int entries)) return InvalidArguments();
                dataMaxEntries = entries;
                break;
            case "--data-max-depth" when command == "scan" && dataMaxDepth is null && i + 1 < args.Length:
                if (!TryPositiveBudget(args[++i], WindowsDataMetadataInventory.MaximumDepth, out int depth)) return InvalidArguments();
                dataMaxDepth = depth;
                break;
            case "--data-max-seconds" when command == "scan" && dataMaxSeconds is null && i + 1 < args.Length:
                if (!TryPositiveBudget(args[++i], WindowsDataMetadataInventory.MaximumTraversalSeconds, out int seconds)) return InvalidArguments();
                dataMaxSeconds = seconds;
                break;
            case "--confirm-data-metadata" when command == "scan" && !confirmDataMetadata:
                confirmDataMetadata = true;
                break;
            case "--confirm-application-events" when command == "scan" && !applicationEvents:
                applicationEvents = true;
                break;
            case "--event-level" when command == "scan" && eventLevel == 0 && i + 1 < args.Length:
                if (args[++i] is not [>= '1' and <= '5']) return InvalidArguments();
                eventLevel = args[i][0] - '0';
                break;
            case "--include-driver-signers" when command == "scan" && !includeDriverSigners:
                includeDriverSigners = true;
                break;
            case "--include-device-identifiers" when command == "scan" && !includeDeviceIdentifiers:
                includeDeviceIdentifiers = true;
                break;
            case "--present-devices" when command == "scan" && !presentDevices:
                presentDevices = true;
                break;
            case "--confirm-driver-packages" when command == "scan" && !confirmDriverPackages:
                confirmDriverPackages = true;
                break;
            case "--docker-config-evidence-stdin" when command == "scan" && !dockerConfigEvidenceStdin:
                dockerConfigEvidenceStdin = true;
                break;
            case "--confirm-local-docker" when command == "scan" && !confirmLocalDocker:
                confirmLocalDocker = true;
                break;
            case "--confirm-platform-posture" when command == "scan" && !confirmPlatformPosture:
                confirmPlatformPosture = true;
                break;
            case "--confirm-winrm-metadata" when command == "scan" && !confirmWinRmMetadata:
                confirmWinRmMetadata = true;
                break;
            case "--portable-app-root" when command == "scan" && portableMarkerRoot is null && i + 1 < args.Length:
                portableMarkerRoot = args[++i];
                break;
            case "--portable-app-marker" when command == "scan" && i + 1 < args.Length &&
                portableMarkers.Count < WindowsPortableMarkerProvider.MaximumMarkers:
                portableMarkers.Add(args[++i]);
                break;
            case "--confirm-portable-app-markers" when command == "scan" && !confirmPortableMarkers:
                confirmPortableMarkers = true;
                break;
            case "--confirm-local-sql-registrations" when command == "scan" && !confirmSqlRegistrations:
                confirmSqlRegistrations = true;
                break;
            case "--db-file-root" when command == "scan" && databaseFileRoot is null && i + 1 < args.Length:
                databaseFileRoot = args[++i];
                break;
            case "--db-file" when command == "scan" && databaseFiles.Count < WindowsDatabaseFileMetadataProvider.MaximumFiles &&
                i + 1 < args.Length:
                databaseFiles.Add(args[++i]);
                break;
            case "--db-app-associations-stdin" when command == "scan" && !databaseAssociationsStdin:
                databaseAssociationsStdin = true;
                break;
            case "--confirm-db-file-metadata" when command == "scan" && !confirmDatabaseFiles:
                confirmDatabaseFiles = true;
                break;
            case "--confirm-process-identity" when command == "scan" && !confirmProcessIdentity:
                confirmProcessIdentity = true;
                break;
            case "--process-id" when command == "scan" && scopedProcessId is null && i + 1 < args.Length:
                if (!int.TryParse(args[++i], System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out int parsedPid) || parsedPid <= 0)
                    return InvalidArguments();
                scopedProcessId = parsedPid;
                break;
            case "--process-start-utc" when command == "scan" && scopedProcessStart is null && i + 1 < args.Length:
                string rawStart = args[++i];
                if (!rawStart.Contains('T') || !(rawStart.EndsWith('Z') || rawStart.EndsWith("+00:00", StringComparison.Ordinal)) ||
                    !DateTimeOffset.TryParse(rawStart, System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.None, out var parsedStart) ||
                    !ApprovedWindowsProcessIdentityCollector.IsValidStart(parsedStart) || parsedStart > DateTimeOffset.UtcNow)
                    return InvalidArguments();
                scopedProcessStart = parsedStart;
                break;
            case "--confirm-local-endpoint-tables" when command == "scan" && !confirmLocalEndpointTables:
                confirmLocalEndpointTables = true;
                break;
            case "--confirm-current-user-vpn" when command == "scan" && !confirmCurrentUserVpn:
                confirmCurrentUserVpn = true;
                break;
            case "--confirm-local-rdp-policy" when command == "scan" && !confirmLocalRdpPolicy:
                confirmLocalRdpPolicy = true;
                break;
            case "--confirm-current-user-proxy" when command == "scan" && !confirmCurrentUserProxy:
                confirmCurrentUserProxy = true;
                break;
            case "--confirm-appx-current-user" when command == "scan" && !confirmAppxCurrentUser:
                confirmAppxCurrentUser = true;
                break;
            case "--confirm-windows-features" when command == "scan" && !confirmWindowsFeatures:
                confirmWindowsFeatures = true;
                break;
            case "--confirm-os-posture" when command == "scan" && !confirmOsPosture:
                confirmOsPosture = true;
                break;
            case "--os-recovery-config" when command == "scan" && osRecoveryConfigured is null && i + 1 < args.Length:
                osRecoveryConfigured = args[++i] switch { "enabled" => true, "disabled" => false, _ => null };
                if (osRecoveryConfigured is null) return InvalidArguments();
                break;
            case "--os-recovery-availability" when command == "scan" && osRecoveryAvailability is null && i + 1 < args.Length:
                osRecoveryAvailability = args[++i] switch
                {
                    "available" => RecoveryAvailability.Available,
                    "unavailable" => RecoveryAvailability.Unavailable,
                    _ => null
                };
                if (osRecoveryAvailability is null) return InvalidArguments();
                break;
            case "--confirm-os-identity" when command == "scan" && !confirmOsIdentity:
                confirmOsIdentity = true;
                break;
            case "--os-servicing-channel" when command == "scan" && osServicingChannel is null && i + 1 < args.Length:
                osServicingChannel = args[++i] switch
                {
                    "ga" => WindowsClientChannel.GeneralAvailability,
                    "ltsc" => WindowsClientChannel.LongTermServicing,
                    "unknown" => WindowsClientChannel.Unknown,
                    _ => null
                };
                if (osServicingChannel is null) return InvalidArguments();
                break;
            case "--confirm-hyperv-metadata" when command == "scan" && !confirmHyperVMetadata:
                confirmHyperVMetadata = true;
                break;
            case "--confirm-wsl-metadata" when command == "scan" && !confirmWslMetadata:
                confirmWslMetadata = true;
                break;
            case "--dry-run" when command == "scan" && !dryRun:
                dryRun = true;
                break;
            default:
                return InvalidArguments();
        }
    }

    if ((profile is not null && (!Catalog.IsNamedProfile(profile) || modules.Count > 0)) ||
        modules.Any(id => !Catalog.All.Any(module => module.Id == id)))
        return InvalidArguments();

    if (osServicingChannel is not null && !confirmOsIdentity ||
        (osRecoveryConfigured.HasValue || osRecoveryAvailability.HasValue) && !confirmOsPosture ||
        (confirmOsIdentity || confirmOsPosture) && (modules is not ["02"] || profile is not null))
        return InvalidArguments();

    if (applicationEvents != (eventLevel != 0) ||
        applicationEvents && (modules is not ["18"] || profile is not null))
        return InvalidArguments();
    if (presentDevices && !confirmDriverPackages) return InvalidArguments();
    if (includeDeviceIdentifiers && !presentDevices) return InvalidArguments();
    if (includeDriverSigners && !confirmDriverPackages) return InvalidArguments();
    if (confirmDriverPackages && (modules is not ["26"] || profile is not null))
        return InvalidArguments();
    if (logConfigFormat.HasValue && (!confirmLogSourceMetadata || !Console.IsInputRedirected || interactive))
        return InvalidArguments();
    if (confirmLogSourceMetadata || discoverLogSources || logSourceFolder is not null || logSourceFile is not null || logSourceKind.HasValue)
    {
        if (!confirmLogSourceMetadata || logSourceFolder is null || (discoverLogSources == (logSourceFile is not null)) || !logSourceKind.HasValue ||
            modules is not ["16"] || profile is not null || dataRoots.Count != 0 || iisFolders.Count != 0 ||
            projects.Count != 0 || contentFolders.Count != 0 || suppliedFilePaths.Count != 0 ||
            identityFolder is not null || identityPaths.Count != 0)
            return InvalidArguments();
        try
        {
            _ = discoverLogSources ? WindowsLogDirectoryCollector.CreateRequest(Guid.NewGuid(), logSourceFolder)
                : WindowsLogSourceMetadataProvider.CreateRequest(Guid.NewGuid(), logSourceFolder, logSourceFile!);
        }
        catch (ArgumentException) { return InvalidArguments(); }
    }
    if (dockerConfigEvidenceStdin && (!confirmLocalDocker || !Console.IsInputRedirected || interactive ||
            logConfigFormat is not null || dataConfigurationFormat is not null || iisTopologyStdin || databaseAssociationsStdin))
        return InvalidArguments();
    if (confirmLocalDocker && (modules is not ["29"] || profile is not null))
        return InvalidArguments();
    if (confirmPlatformPosture && (modules is not ["22"] || profile is not null))
        return InvalidArguments();
    if (databaseAssociationsStdin && (!confirmDatabaseFiles || !Console.IsInputRedirected || interactive ||
            logConfigFormat is not null || dataConfigurationFormat is not null || iisTopologyStdin))
        return InvalidArguments();
    if (confirmSqlRegistrations && (modules is not ["14"] || profile is not null))
        return InvalidArguments();
    if (confirmDatabaseFiles || databaseFileRoot is not null || databaseFiles.Count > 0)
    {
        if (!confirmDatabaseFiles || databaseFileRoot is null || modules is not ["14"] || profile is not null)
            return InvalidArguments();
        try { _ = ScopedDatabaseFileScan.Validate(Guid.NewGuid(), databaseFileRoot, databaseFiles); }
        catch (ArgumentException) { return InvalidArguments(); }
    }
    if ((confirmProcessIdentity || scopedProcessId.HasValue || scopedProcessStart.HasValue) &&
        (!confirmProcessIdentity || !scopedProcessId.HasValue || !scopedProcessStart.HasValue ||
            modules is not ["10"] || profile is not null))
        return InvalidArguments();
    if ((confirmCurrentUserProxy || confirmLocalRdpPolicy || confirmCurrentUserVpn || confirmLocalEndpointTables) && (modules is not ["06"] || profile is not null))
        return InvalidArguments();
    if (confirmWinRmMetadata && (modules is not ["27"] || profile is not null))
        return InvalidArguments();
    if (confirmPortableMarkers || portableMarkerRoot is not null || portableMarkers.Count > 0)
    {
        if (!confirmPortableMarkers || portableMarkerRoot is null || modules is not ["08"] ||
            profile is not null)
            return InvalidArguments();
        try { _ = ScopedPortableSoftwareScan.Validate(Guid.NewGuid(), portableMarkerRoot, portableMarkers); }
        catch (ArgumentException) { return InvalidArguments(); }
    }
    if ((confirmWindowsFeatures || confirmAppxCurrentUser) &&
        (modules is not ["08"] || profile is not null))
        return InvalidArguments();

    if ((confirmWslMetadata || confirmHyperVMetadata) && (modules is not ["28"] || profile is not null ||
        confirmWslMetadata && confirmHyperVMetadata))
        return InvalidArguments();

    bool appDiscovery = iisTopologyStdin && modules.Count == 2 && modules.Contains("11") && modules.Contains("12");
    if (iisTopologyStdin && (iisFolders.Count == 0 || !Console.IsInputRedirected || interactive) ||
        confirmIisContent && (!confirmIisMetadata || iisFolders.Count == 0) ||
        confirmIisMetadata && iisFolders.Count == 0 ||
        iisFolders.Count > 0 && (modules is not ["11"] && !appDiscovery || profile is not null ||
            !iisFolders.Any(folder => folder.Role == IisMetadataFolderRole.ApplicationRoot) ||
            iisFolders.Any(parent => parent.Role == IisMetadataFolderRole.SeparatelyApprovedPeerParent &&
                !iisFolders.Any(app => app.Role == IisMetadataFolderRole.ApplicationRoot &&
                    WindowsIisFolderMetadataReader.IsDirectParent(parent.Path, app.Path))) ||
            (!dryRun && !confirmIisMetadata)))
        return InvalidArguments();
    static bool TryPositiveBudget(string text, int maximum, out int result) =>
        int.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture,
            out result) && result >= 1 && result <= maximum;

    bool customDataBudget = dataMaxEntries.HasValue || dataMaxDepth.HasValue || dataMaxSeconds.HasValue;
    if (customDataBudget && (dataRoots.Count == 0 || projects.Count != 0))
        return InvalidArguments();
    var dataBudget = new DataMetadataBudget(dataMaxEntries ?? WindowsDataMetadataInventory.MaximumEntries,
        dataMaxDepth ?? WindowsDataMetadataInventory.MaximumDepth, dataMaxSeconds ?? WindowsDataMetadataInventory.MaximumTraversalSeconds);

    bool scopedDataPlan = modules is ["19"] && profile is null ||
        profile == "full" && modules.Count == 0;
    if (confirmDataMetadata && dataRoots.Count == 0 || dataRoots.Count > 0 &&
        (!scopedDataPlan || iisFolders.Count > 0 || (!dryRun && !confirmDataMetadata)))
        return InvalidArguments();

    if (dataConfigurationFormat is not null &&
        (dataRoots.Count == 0 || !confirmDataMetadata || iisTopologyStdin || !Console.IsInputRedirected || interactive))
        return InvalidArguments();

    if (projects.Count != 0 && (profile != "full" || dryRun || !confirmDataMetadata ||
        suppliedFilePaths.Count != 0 || projects.Any(path => !ProjectInspection.InScope(path, dataRoots))))
        return InvalidArguments();

    var identityFiles = new List<WindowsExplicitDataText.Selection>();
    if (confirmFileIdentity || confirmFileHash || confirmFileParser || identityFolder is not null || identityPaths.Count > 0)
    {
        if (!confirmFileIdentity || identityFolder is null || identityPaths.Count != 2 ||
            modules is not ["19"] || profile is not null || dataRoots.Count != 0 ||
            projects.Count != 0 || suppliedFilePaths.Count != 0 || contentFolders.Count != 0 ||
            confirmConfigurationFiles || dataConfigurationFormat is not null || iisFolders.Count != 0)
            return InvalidArguments();
        foreach (string path in identityPaths)
        {
            if (!WindowsExplicitDataText.TrySelect(path, [identityFolder], out var selection) || selection is null ||
                identityFiles.Any(existing => existing.Name.Equals(selection.Name, StringComparison.OrdinalIgnoreCase)))
                return InvalidArguments();
            identityFiles.Add(selection);
        }
    }

    var selectedFiles = new List<WindowsExplicitDataText.Selection>();
    if (confirmConfigurationFiles != (suppliedFilePaths.Count > 0) ||
        contentFolders.Count > 0 && suppliedFilePaths.Count == 0 ||
        suppliedFilePaths.Count > 0 && (!scopedDataPlan || iisFolders.Count > 0 || dataConfigurationFormat is not null ||
            contentFolders.Count == 0 && (dataRoots.Count == 0 || !confirmDataMetadata)))
        return InvalidArguments();
    var authorizedFolders = contentFolders.Count > 0 ? contentFolders : dataRoots;
    foreach (string path in suppliedFilePaths)
    {
        if (!WindowsExplicitDataText.TrySelect(path, authorizedFolders, out var file) || file is null ||
            selectedFiles.Any(existing => existing.Root == file.Root &&
                existing.Name.Equals(file.Name, StringComparison.OrdinalIgnoreCase)))
            return InvalidArguments();
        selectedFiles.Add(file);
    }

    IisFolderHintSelection? iisHints = null;
    if (iisTopologyStdin)
    {
        if (!dryRun && !OperatingSystem.IsWindows())
            return UnsupportedPlatform();
        using var input = Console.OpenStandardInput();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        iisHints = await IisFolderHintSelection.ReadAsync(input, iisFolders, deadline.Token);
        if (iisHints.ErrorCode is { } error)
        {
            Console.Error.WriteLine($"IIS declaration input rejected: {error}.");
            return 2;
        }
        if (dryRun)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                Module = "11", iisHints.MatchedRoots, iisHints.RejectedDeclarations, iisHints.AmbiguousDeclarations,
                SelectedFolders = iisHints.Folders.Count,
                DeclaredApplicationPlacements = iisHints.PlacementCounts.DistinctPlacements,
                ApprovedRootsWithMultipleApplications = iisHints.PlacementCounts.RootsWithMultipleApplications
            }, ReportWriter.Json));
            return 0;
        }
        if (iisHints.MatchedRoots == 0)
        {
            Console.Error.WriteLine("No IIS application declaration matched an approved folder. No folders were read.");
            return 2;
        }
    }
    if (iisFolders.Count > 0 && !dryRun)
    {
        var scoped = new ScopedIisFolderScan(iisHints?.Folders ?? iisFolders, confirmIisContent, TimeProvider.System, iisHints);
        registry = appDiscovery && iisHints is { } approvedHints
            ? new CollectorRegistry([scoped, new ScopedIisApplicationDiscovery(approvedHints, scoped, TimeProvider.System)])
            : new CollectorRegistry([scoped]);
    }

    var selectedProfile = profile ?? (modules.Count > 0 ? "custom" : command == "modules" ? "full" : "quick");
    var plan = selectedProfile == "custom"
        ? Catalog.All.Where(module => modules.Contains(module.Id)).ToArray()
        : Catalog.ForProfile(selectedProfile);

    if (confirmWslMetadata && !dryRun)
        registry = new CollectorRegistry([WindowsVirtualizationCollector.ForApprovedCurrentUserWslMetadata()]);
    if (confirmHyperVMetadata && !dryRun)
        registry = new CollectorRegistry([WindowsVirtualizationCollector.ForApprovedLocalHyperVMetadata()]);

    if (command != "scan" || dryRun)
    {
        var availability = plan.Select(module =>
        {
            var registered = registry.Find(module.Id);
            var descriptor = registered?.Descriptor ?? module;
            return new
            {
                descriptor.Id, descriptor.Name, descriptor.Version,
                availability = registered is not null || applicationEvents || iisFolders.Count > 0 ||
                    module.Id == "16" && confirmLogSourceMetadata && OperatingSystem.IsWindows() ||
                    module.Id == "29" && confirmLocalDocker && OperatingSystem.IsWindows() ||
                    module.Id == "19" && (dataRoots.Count > 0 || selectedFiles.Count > 0 || identityFiles.Count == 2 && OperatingSystem.IsWindows()) ? "Partial" : "NotSupported"
            };
        });
        if (interactive)
        {
            foreach (var item in availability)
                Console.WriteLine($"  {item.Id}  {item.Name,-32} {item.availability}");
            if (dataRoots.Count > 0)
                Console.WriteLine(FormattableString.Invariant(
                    $"  Metadata only: {dataRoots.Count} root(s), up to {dataBudget.Entries} entries, {dataBudget.Depth} levels, {dataBudget.Seconds} seconds per root."));
            if (selectedFiles.Count > 0)
                Console.WriteLine(FormattableString.Invariant(
                    $"  Exact-file content: {selectedFiles.Count} selected file(s), up to {ExplicitTextSelectionLimits.MaximumFileBytes} bytes and {WindowsExplicitDataText.MaximumReadSeconds} seconds each."));
        }
        else if (applicationEvents)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                modules = availability,
                applicationEvents = new { channel = "Application", level = eventLevel, daysUtc = 30,
                    maxRecords = ApprovedApplicationEvents.Limit, payloads = false }
            }, ReportWriter.Json));
        }
        else if (confirmDriverPackages)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                modules = availability,
                driverPackages = new { approved = true, readOnly = true, localClassRegistry = !presentDevices,
                    presentDevices, deviceIdentifiers = includeDeviceIdentifiers,
                    signerMetadata = includeDriverSigners, signerMaximumRows = WindowsDriverCollector.NativeSignerRowLimit,
                    maximumRows = WindowsDriverCollector.InstalledRowLimit, binaryReads = false }
            }, ReportWriter.Json));
        }
        else if (confirmFileIdentity)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                modules = availability,
                fileIdentity = new { approved = true, exactFiles = identityFiles.Count, sameFolder = true,
                    readOnly = true, contentReads = confirmFileHash || confirmFileParser, rawIdentifiers = false,
                    hashComparison = confirmFileHash, parserOutcome = confirmFileParser,
                    maximumHashBytesPerPass = WindowsApprovedFileHash.MaximumBytes, rawDigests = false }
            }, ReportWriter.Json));
        }
        else if (confirmLogSourceMetadata)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                modules = availability,
                logSourceMetadata = new { approved = true, exactFiles = discoverLogSources ? 0 : 1, category = logSourceKind!.Value.ToString(),
                    localOnly = true, readOnly = true, contentReads = false, directoryDiscovery = discoverLogSources, rawPaths = false,
                    maximumEntries = discoverLogSources ? WindowsLogDirectoryCollector.MaximumEntries : 1, recursive = false,
                    suppliedConfiguration = logConfigFormat?.ToString(),
                    compareObservedDirectFiles = discoverLogSources && logConfigFormat.HasValue, maximumConfigurationBytes = ApprovedLogConfigurationEvidence.MaximumBytes }
            }, ReportWriter.Json));
        }
        else if (confirmLocalDocker)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                modules = availability,
                suppliedDockerConfiguration = dockerConfigEvidenceStdin ? new { maximumBytes = SuppliedInventoryImport.MaximumBytes,
                    liveWorkloadAssociation = false, additionalDaemonRequests = false } : null,
                localDocker = new { approved = true, localOnly = true, readOnly = true,
                    maximumRows = ApprovedDockerInventoryCollector.MaximumRows,
                    maximumStats = ApprovedDockerInventoryCollector.MaximumStats,
                    inspect = false, workloadActions = false }
            }, ReportWriter.Json));
        }
        else if (confirmPlatformPosture)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                modules = availability,
                platformPosture = new { approved = true, localOnly = true, readOnly = true,
                    remediation = false, recoveryMaterial = false }
            }, ReportWriter.Json));
        }
        else if (confirmDatabaseFiles || confirmSqlRegistrations)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                modules = availability,
                databaseFileMetadata = confirmDatabaseFiles ? new { approved = true, count = databaseFiles.Count,
                    maximumFiles = WindowsDatabaseFileMetadataProvider.MaximumFiles, attributesOnly = true,
                    readContents = false, connectToEngine = false, applicationAssociationsStdin = databaseAssociationsStdin } : null,
                sqlServerRegistrations = confirmSqlRegistrations ? new { approved = true, readOnly = true,
                    localOnly = true, viewCount = 2, readNamesOrValues = false, connectToEngine = false } : null
            }, ReportWriter.Json));
        }
        else if (confirmProcessIdentity)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                modules = availability,
                processIdentity = new { approved = true, readOnly = true, maximumProcesses = 1,
                    requireCreationTime = true, readProcessMemory = false, exportIdentifiers = false }
            }, ReportWriter.Json));
        }
        else if (confirmCurrentUserProxy || confirmLocalRdpPolicy || confirmCurrentUserVpn || confirmLocalEndpointTables)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                modules = availability,
                currentUserProxy = confirmCurrentUserProxy ? new { approved = true, readOnly = true, currentUserOnly = true,
                    manualFlagOnly = true, effectiveRouting = false, networkRequests = false } : null,
                localRdpPolicy = confirmLocalRdpPolicy ? new { approved = true, readOnly = true, localOnly = true,
                    maxRegistryValues = 2, listenerChecks = false, networkRequests = false } : null,
                currentUserVpn = confirmCurrentUserVpn ? new { approved = true, readOnly = true, currentUserOnly = true,
                    maximumProfiles = ApprovedCurrentUserVpnCollector.MaximumProfiles,
                    maximumSeconds = ApprovedCurrentUserVpnCollector.MaximumSeconds, connectionChecks = false } : null,
                localEndpointTables = confirmLocalEndpointTables ? new { approved = true, readOnly = true,
                    localOnly = true, ipv4 = true, ipv6 = true, tcp = true, udp = true,
                    maximumRowsPerTable = ApprovedLocalEndpointTableCollector.MaximumRowsPerTable,
                    maximumBytesPerTable = ApprovedLocalEndpointTableCollector.MaximumBytesPerTable,
                    addressesOrPortsExported = false, pidValuesExported = false, networkRequests = false } : null
            }, ReportWriter.Json));
        }
        else if (confirmWinRmMetadata)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                modules = availability,
                winRmMetadata = new { approved = true, localOnly = true, readOnly = true,
                    maximumListeners = ApprovedWinRmCollector.MaximumListeners, remoteReachability = false,
                    roleMembership = false }
            }, ReportWriter.Json));
        }
        else if (confirmPortableMarkers || confirmAppxCurrentUser || confirmWindowsFeatures)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                modules = availability,
                portableAppMarkers = confirmPortableMarkers ? new { approved = true, count = portableMarkers.Count,
                    maximumMarkers = WindowsPortableMarkerProvider.MaximumMarkers, attributesOnly = true,
                    enumeration = false, readsContent = false } : null,
                appxPackages = confirmAppxCurrentUser ? new { approved = true, readOnly = true, currentUserOnly = true,
                    maximumPackages = ApprovedAppxPackageCollector.MaximumPackages,
                    maximumSeconds = ApprovedAppxPackageCollector.MaximumSeconds } : null,
                windowsFeatures = confirmWindowsFeatures ? new { approved = true, maximumRows = 8192, readOnly = true } : null
            }, ReportWriter.Json));
        }
        else if (confirmOsIdentity || confirmOsPosture)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                modules = availability,
                osIdentity = confirmOsIdentity ? new { approved = true, localDomainJoin = true, productActivation = true,
                    declaredServicingChannel = (osServicingChannel ?? WindowsClientChannel.Unknown).ToString() } : null,
                osPosture = confirmOsPosture ? new { approved = true, localSecurityIndicators = true,
                    storedUpdateHistory = true, processorVirtualization = true,
                    declaredRecoveryConfiguration = osRecoveryConfigured,
                    declaredRecoveryAvailability = osRecoveryAvailability?.ToString() } : null
            }, ReportWriter.Json));
        }
        else if (dataRoots.Count > 0 || selectedFiles.Count > 0)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                modules = availability,
                metadata = new { roots = dataRoots.Count, budget = dataBudget, approved = confirmDataMetadata },
                exactFileContent = new { files = selectedFiles.Count, maximumBytes = ExplicitTextSelectionLimits.MaximumFileBytes,
                    maximumSeconds = WindowsExplicitDataText.MaximumReadSeconds, approved = confirmConfigurationFiles }
            }, ReportWriter.Json));
        }
        else
        {
            Console.WriteLine(JsonSerializer.Serialize(availability, ReportWriter.Json));
        }
        return 0;
    }

    if (!OperatingSystem.IsWindows())
        return UnsupportedPlatform();

    using var cancellation = new CancellationTokenSource();
    ConsoleCancelEventHandler handler = (_, eventArgs) =>
    {
        eventArgs.Cancel = !cancellation.IsCancellationRequested;
        cancellation.Cancel();
    };
    Console.CancelKeyPress += handler;
    try
    {
        var parent = ValidateOutputParent(output ?? AppContext.BaseDirectory);
        if (applicationEvents)
            registry = new CollectorRegistry([new ApprovedApplicationEvents(eventLevel, DateTimeOffset.UtcNow)]);
        if (confirmDriverPackages)
            registry = new CollectorRegistry([new WindowsDriverCollector(DateTimeOffset.UtcNow, presentDevices, includeDeviceIdentifiers, includeDriverSigners)]);
        if (confirmFileIdentity)
            registry = new CollectorRegistry([new ScopedFileIdentityScan(identityFiles[0], identityFiles[1], TimeProvider.System, confirmFileHash, confirmFileParser)]);
        if (confirmLogSourceMetadata)
        {
            EMI.Abstractions.ICollector logCollector;
            if (discoverLogSources)
                logCollector = ScopedLogSourceScan.CreateDirectory(logSourceFolder!, logSourceKind!.Value, TimeProvider.System, logConfigFormat);
            else if (logConfigFormat is { } logFormat)
            {
                using var input = Console.OpenStandardInput();
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation.Token);
                deadline.CancelAfter(TimeSpan.FromSeconds(5));
                LogConfigurationEvidence evidence;
                try
                {
                    evidence = await ScopedLogSourceScan.ReadConfigurationAsync(logSourceFolder!, logSourceFile!, logFormat, input, deadline.Token);
                }
                catch (OperationCanceledException) when (deadline.IsCancellationRequested)
                {
                    Console.Error.WriteLine("Supplied log configuration input did not finish in time. No scan was started.");
                    return cancellation.IsCancellationRequested ? 130 : 2;
                }
                logCollector = ScopedLogSourceScan.WithConfiguration(
                    ScopedLogSourceScan.Create(logSourceFolder!, logSourceFile!, logSourceKind!.Value, TimeProvider.System),
                    evidence, TimeProvider.System);
            }
            else logCollector = ScopedLogSourceScan.Create(logSourceFolder!, logSourceFile!, logSourceKind!.Value, TimeProvider.System);
            registry = new CollectorRegistry([logCollector]);
        }
        if (confirmLocalDocker)
        {
            Collection? suppliedDockerConfiguration = null;
            if (dockerConfigEvidenceStdin)
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation.Token);
                deadline.CancelAfter(TimeSpan.FromSeconds(5));
                try
                {
                    using var input = Console.OpenStandardInput();
                    suppliedDockerConfiguration = await SuppliedInventoryImport.ReadAsync("29", input,
                        TimeProvider.System, deadline.Token, LocalContainerEngine.Docker);
                }
                catch (Exception ex) when (ex is IOException or FormatException or JsonException or
                    InvalidOperationException or ArgumentException or OperationCanceledException)
                {
                    Console.Error.WriteLine("Supplied Docker configuration was invalid or unavailable. No scan was started.");
                    return cancellation.IsCancellationRequested ? 130 : 2;
                }
            }

            EMI.Abstractions.ICollector docker = new ApprovedDockerInventoryCollector(DateTimeOffset.UtcNow);
            if (suppliedDockerConfiguration is not null)
                docker = new DockerDeclaredConfigurationCollector(docker, suppliedDockerConfiguration, TimeProvider.System);
            registry = new CollectorRegistry([docker]);
        }
        if (confirmPlatformPosture)
            registry = new CollectorRegistry([new ApprovedPlatformPostureCollector(DateTimeOffset.UtcNow)]);
        if (confirmDatabaseFiles || confirmSqlRegistrations)
        {
            IReadOnlyList<DatabaseFileAssociation>? links = null;
            if (databaseAssociationsStdin)
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation.Token);
                deadline.CancelAfter(TimeSpan.FromSeconds(5));
                try
                {
                    using var input = Console.OpenStandardInput();
                    links = await ScopedDatabaseFileScan.ReadAssociationsAsync(input, databaseFiles.Count, deadline.Token);
                }
                catch (Exception ex) when (ex is IOException or FormatException or JsonException or OperationCanceledException)
                {
                    Console.Error.WriteLine("Supplied database association input was invalid or unavailable. No scan was started.");
                    return cancellation.IsCancellationRequested ? 130 : 2;
                }
            }
            EMI.Abstractions.ICollector? database = confirmDatabaseFiles
                ? ScopedDatabaseFileScan.Create(databaseFileRoot!, databaseFiles, TimeProvider.System, links) : null;
            if (confirmSqlRegistrations)
                database = new ApprovedSqlServerRegistrationCollector(database, DateTimeOffset.UtcNow);
            registry = new CollectorRegistry([database!]);
        }
        if (confirmProcessIdentity)
            registry = new CollectorRegistry([new ApprovedWindowsProcessIdentityCollector(scopedProcessId!.Value,
                scopedProcessStart!.Value, DateTimeOffset.UtcNow)]);
        if (confirmCurrentUserProxy || confirmLocalRdpPolicy || confirmCurrentUserVpn || confirmLocalEndpointTables)
        {
            var approvedAt = DateTimeOffset.UtcNow;
            EMI.Abstractions.ICollector network = confirmCurrentUserProxy
                ? new ApprovedCurrentUserProxyCollector(approvedAt) : new WindowsNetworkCollector();
            if (confirmLocalRdpPolicy)
                network = new ApprovedLocalRemoteDesktopPolicyCollector(network, approvedAt);
            if (confirmCurrentUserVpn)
                network = new ApprovedCurrentUserVpnCollector(network, approvedAt);
            if (confirmLocalEndpointTables)
                network = new ApprovedLocalEndpointTableCollector(network, approvedAt);
            registry = new CollectorRegistry([network]);
        }
        if (confirmWinRmMetadata)
            registry = new CollectorRegistry([new ApprovedWinRmCollector(DateTimeOffset.UtcNow)]);
        if (confirmPortableMarkers || confirmAppxCurrentUser || confirmWindowsFeatures)
        {
            var approvedAt = DateTimeOffset.UtcNow;
            EMI.Abstractions.ICollector software =
                confirmWindowsFeatures ? new ApprovedWindowsFeatureCollector(approvedAt, approvedAt.AddMinutes(2)) :
                new WindowsSoftwareCollector();
            if (confirmAppxCurrentUser)
                software = new ApprovedAppxPackageCollector(software, approvedAt);
            if (confirmPortableMarkers)
                software = ScopedPortableSoftwareScan.Create(software, portableMarkerRoot!, portableMarkers, TimeProvider.System);
            registry = new CollectorRegistry([software]);
        }
        if (confirmOsIdentity)
        {
            var approvedAt = DateTimeOffset.UtcNow;
            var expiresAt = approvedAt.AddMinutes(2);
            var approval = new ApprovedSuppliedOsScope(Guid.NewGuid(), Guid.NewGuid(), approvedAt, expiresAt,
                [], false, IncludeDeviceJoin: true, IncludeServicing: true, IncludeActivation: true);
            registry = new CollectorRegistry([new ApprovedOsIdentityCollector(new WindowsOsCollector(),
                WindowsLicenseCollector.ForApprovedActivation(approvedAt, expiresAt),
                WindowsDomainJoinEvidence.Read, approval, osServicingChannel ?? WindowsClientChannel.Unknown,
                TimeProvider.System)]);
        }
        if (confirmOsPosture)
        {
            var approvedAt = DateTimeOffset.UtcNow;
            var expiresAt = approvedAt.AddMinutes(2);
            registry = new CollectorRegistry([new ApprovedOsPostureCollector(registry.Find("02")!,
                new WindowsSecurityPostureCollector(), new ApprovedWindowsUpdateCollector(approvedAt, expiresAt),
                new WindowsVirtualizationCollector(), approvedAt, expiresAt, osRecoveryConfigured,
                osRecoveryAvailability, TimeProvider.System)]);
        }
        InferenceResult? configuration = null;
        if (dataConfigurationFormat is { } format)
        {
            using var input = Console.OpenStandardInput();
            using var inputDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation.Token);
            inputDeadline.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                configuration = await ReadOneConfigurationAsync(format, input, inputDeadline.Token);
            }
            catch (OperationCanceledException) when (inputDeadline.IsCancellationRequested)
            {
                Console.Error.WriteLine("Supplied configuration input did not finish in time. No scan was started.");
                return cancellation.IsCancellationRequested ? 130 : 2;
            }
        }
        // Freeze separately selected project metadata approvals before scan execution.
        var projectOperation = Guid.NewGuid();
        var projectApprovedAt = TimeProvider.System.GetUtcNow();
        var projectBudget = DataMetadataBudget.Default;
        var projectApprovals = projects.Select(folder => ProjectInspection.Request(projectOperation, folder, dataRoots, projectBudget))
            .Select(request => new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget,
                projectApprovedAt, projectApprovedAt.AddMinutes(3))).ToArray();
        var projectConsent = new ScanOperationConsent(projectOperation, projectApprovals, TimeProvider.System);
        ScanReport report;
        DirectoryInfo destination;
        await using (var display = interactive ? new ConsoleScanDisplay() : null)
        {
            if (dataRoots.Count > 0)
            {
                var scopedData = new ScopedDataMetadataScan(dataRoots, TimeProvider.System,
                    display is null ? null : display.FileInventoryProgress, dataBudget);
                registry = new CollectorRegistry(Catalog.All.Where(item => item.Id != "19")
                    .Select(item => registry.Find(item.Id)).OfType<EMI.Abstractions.ICollector>().Append(scopedData));
            }
            var contentEvidence = new List<Observation>();
            bool incompleteContent = false;
            // Consume the frozen project metadata approvals before unrelated module collection can outlast them.
            // Reordering does not renew approval, change its scope, or permit any file content reads.
            ProjectReview? review = null;
            if (projects.Count != 0 && !cancellation.IsCancellationRequested)
            {
                display?.SetStage("Listing project configuration files...");
                try
                {
                    var batches = projects.Select(folder => ProjectInspection.DiscoverAuthorized(projectConsent,
                        projectOperation, folder, dataRoots, projectBudget, cancellation.Token)).ToArray();
                    var batch = ProjectInspection.Combine(batches);
                    // Discovery is metadata consent, never implicit consent to read every discovered file.
                    bool discoveryComplete = batch.Coverage == "CompletedWithinScope";
                    incompleteContent |= !discoveryComplete || batch.Files.Count > 0;
                    contentEvidence.Add(new("projectInspection", "discoveredContentNotAuthorizedCount",
                        discoveryComplete || batch.Files.Count > 0 ? batch.Files.Count : null,
                        "Scoped project metadata only", DateTimeOffset.UtcNow, Unit: "count",
                        ValueStatus: discoveryComplete ? "Present" : "Partial",
                        Classification: DataClassification.Restricted));
                    review = new(string.Join(" | ", projects), batch.Coverage, []);
                    var diagnostics = new List<string>();
                    for (int n = 0; n < batches.Length; n++)
                    {
                        var project = batches[n];
                        string entity = FormattableString.Invariant($"projectInspection.{n + 1}");
                        contentEvidence.Add(new(entity, "discoveryCoverage",
                            project.Coverage, "Scoped project inventory", DateTimeOffset.UtcNow, Classification: DataClassification.Restricted));
                        bool projectComplete = project.Coverage == "CompletedWithinScope";
                        contentEvidence.Add(new(entity, "discoveredContentNotAuthorizedCount",
                            projectComplete || project.Files.Count > 0 ? project.Files.Count : null,
                            "Scoped project metadata only", DateTimeOffset.UtcNow, Unit: "count",
                            ValueStatus: projectComplete ? "Present" : "Partial",
                            Classification: DataClassification.Restricted));
                        if (project.Coverage is not ("PartialCoverage" or "CompletedWithinScope"))
                            diagnostics.Add(FormattableString.Invariant($"Project {n + 1}: {project.Coverage}."));
                        foreach (var (flag, label) in new (ProjectInspection.DiscoveryLimit, string)[]
                        {
                            (ProjectInspection.DiscoveryLimit.EntryBudget, "project entry budget reached"),
                            (ProjectInspection.DiscoveryLimit.DirectoryCandidateLimit, "directory candidate limit reached"),
                            (ProjectInspection.DiscoveryLimit.Depth, "depth limit reached"),
                            (ProjectInspection.DiscoveryLimit.Time, "time limit reached"),
                            (ProjectInspection.DiscoveryLimit.ChildAccessDenied, "access denied to a subfolder"),
                            (ProjectInspection.DiscoveryLimit.ChildUnavailable, "a subfolder was unavailable"),
                            (ProjectInspection.DiscoveryLimit.ScopeExcluded, "an entry could not be included within the approved scope")
                        })
                        {
                            if (!project.Limits.HasFlag(flag)) continue;
                            contentEvidence.Add(new(entity, "discoveryLimit." + flag, true, "Scoped project inventory",
                                DateTimeOffset.UtcNow, Classification: DataClassification.Restricted));
                            diagnostics.Add(FormattableString.Invariant($"Project {n + 1}: {label}."));
                        }
                    }
                    review = review with { DiscoveryDiagnostics = diagnostics };
                }
                catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
            }
            var scanner = new Scanner(registry, TimeProvider.System);
            display?.SetStage("Collecting local inventory...");
            report = await scanner.ScanAsync(MachineId(), selectedProfile, plan, cancellation.Token,
                display is null ? null : display.CollectionProgress);
            if (configuration is { } supplied)
            {
                contentEvidence.AddRange(ScopedIisFolderScan.InferenceObservations(supplied, "suppliedDataConfiguration", report.CompletedAtUtc));
                incompleteContent |= supplied.Coverage != "Evaluated";
            }
            // Exact-file approvals are established once from the already confirmed explicit selections.
            // Project discovery must not mint additional content approvals.
            var contentOperation = Guid.NewGuid();
            var contentApprovedAt = TimeProvider.System.GetUtcNow();
            var contentApprovals = confirmConfigurationFiles
                ? selectedFiles.Select(file => WindowsExplicitDataText.ContentRequest(contentOperation, file))
                    .Select(request => new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget,
                        contentApprovedAt, contentApprovedAt.AddMinutes(2))).ToArray()
                : [];
            var contentConsent = new ScanOperationConsent(contentOperation, contentApprovals, TimeProvider.System);
            for (int i = 0; i < selectedFiles.Count && !cancellation.IsCancellationRequested; i++)
            {
                display?.SetStage($"Checking text file {i + 1}/{selectedFiles.Count}...");
                InferenceResult result;
                WindowsExplicitDataText.Metadata? metadata;
                try { result = WindowsExplicitDataText.ReadAuthorized(contentConsent, contentOperation, selectedFiles[i], cancellation.Token, out metadata); }
                catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { break; }
                var file = selectedFiles[i];
                review?.Files.Add(new(file.Root + "\\" + file.Name, result.Coverage,
                    result.Findings.Select(f => new ProjectFinding(f.Id, f.Description, f.Basis, f.Outcome)
                    { EnvironmentHint = ProjectFinding.EnvironmentHintForFile(file.Name), Location = f.Location }).ToArray(),
                    metadata?.Length, metadata?.Creation, metadata?.Modified)
                    { ComparableSettings = result.ComparableSettings, AvailableRules = result.CriteriaAvailable });
                incompleteContent |= result.Coverage != "Evaluated";
                contentEvidence.AddRange(ScopedIisFolderScan.InferenceObservations(result,
                    FormattableString.Invariant($"selectedDataText.{i + 1}"), DateTimeOffset.UtcNow));
            }
            if (contentEvidence.Count > 0 || cancellation.IsCancellationRequested)
            {
                var runs = report.Runs.Select(run => run.Collector.Id == "19"
                    ? run with
                    {
                        Result = selectedFiles.Count > 0 && dataRoots.Count == 0
                            ? new Collection(incompleteContent ? RunStatus.Partial : RunStatus.Success,
                                "Explicit text files only; no folder metadata inventory was requested.", contentEvidence.AsReadOnly())
                            : run.Result with { Observations = [.. run.Result.Observations, .. contentEvidence] }
                    }
                    : run).ToArray();
                var status = cancellation.IsCancellationRequested ? RunStatus.Cancelled :
                    incompleteContent || runs.Any(run => run.Result.Status != RunStatus.Success) ? RunStatus.Partial : RunStatus.Success;
                report = report with { Runs = runs, Status = status };
            }
            display?.SetStage("Generating HTML and JSON report, manifest and checksums...");
            destination = CreatePrivateDirectory(parent, report.ScanId);
            report = VerifiedOutputAclReport.Append(report, DateTimeOffset.UtcNow);
            if (review is not null && cancellation.IsCancellationRequested) review = review with { Coverage = "Cancelled" };
            ReportWriter.Write(report, destination, review);
        }
        if (interactive)
        {
            ConsoleTheme.WriteLine($"Scan status: {report.Status}",
                report.Status == RunStatus.Success ? ConsoleColor.Green : ConsoleColor.Yellow);
            ConsoleTheme.WriteLine($"Report ready: {destination.FullName}", ConsoleColor.Cyan);
        }
        else
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                report.ScanId, report.Status, output = destination.FullName
            }, ReportWriter.Json));
        }
        return cancellation.IsCancellationRequested ? 130 : report.Status == RunStatus.Success ? 0 : 1;
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
        System.Security.SecurityException or NotSupportedException)
    {
        Console.Error.WriteLine("Could not write the report to a private local directory. Use scan --output with a writable directory on a fixed local drive.");
        return 4;
    }
    finally
    {
        Console.CancelKeyPress -= handler;
    }
}

static async Task<int> ExportSbomAsync(string[] args)
{
    if (args is not ["export-sbom", "--candidate-version", var version, "--nuget-lock-stdin"] ||
        !Console.IsInputRedirected || !NuGetLockSbom.IsCandidateVersion(version))
        return InvalidArguments();

    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    var buffer = new byte[NuGetArtifactParser.MaximumBytes + 1];
    try
    {
        using var input = Console.OpenStandardInput();
        int received = 0;
        while (received < buffer.Length)
        {
            int read = await input.ReadAsync(buffer.AsMemory(received), deadline.Token);
            if (read == 0) break;
            received += read;
        }
        var document = NuGetLockSbom.Export(buffer.AsMemory(0, received), version);
        if (document is null)
        {
            Console.Error.WriteLine("Supplied NuGet lock evidence is invalid, unsupported, ambiguous or exceeds the budget.");
            return 2;
        }
        Console.WriteLine(document);
        return 0;
    }
    catch (OperationCanceledException) when (deadline.IsCancellationRequested)
    {
        Console.Error.WriteLine("Supplied SBOM input deadline exceeded.");
        return 2;
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
    {
        Console.Error.WriteLine("Supplied SBOM input or output is unavailable.");
        return 4;
    }
    finally { CryptographicOperations.ZeroMemory(buffer); }
}

static async Task<int> InspectSuppliedInventoryAsync(string[] args)
{
    bool html = args is ["inspect-supplied-inventory", "--module", "10", "--format", "html"];
    if (!Console.IsInputRedirected || (!html &&
        args is not ["inspect-supplied-inventory", "--module", ("06" or "08" or "09" or "10" or "14" or "29")]))
        return InvalidArguments();
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    try
    {
        var started = DateTimeOffset.UtcNow;
        using var input = Console.OpenStandardInput();
        var result = await SuppliedInventoryImport.ReadAsync(args[2], input, TimeProvider.System, deadline.Token);
        if (!html)
            Console.WriteLine(JsonSerializer.Serialize(result, ReportWriter.Json));
        else
        {
            var ended = DateTimeOffset.UtcNow;
            if (ended < started) ended = started;
            var run = new CollectorRun(Guid.NewGuid(), new("10", "Processes and performance"), started, ended,
                (ended - started).TotalMilliseconds, result);
            var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "supplied-input", "supplied-process-traffic",
                started, ended, result.Status, [run]);
            Console.Write(ReportWriter.RenderStandaloneHtml(report));
        }
        return 0;
    }
    catch (Exception ex) when (ex is FormatException or JsonException or InvalidOperationException or ArgumentException or
        IOException or OperationCanceledException)
    {
        Console.Error.WriteLine("Supplied inventory input was invalid, unavailable, or outside the input budget.");
        return 2;
    }
}

static async Task<int> InspectMsixManifestAsync(string[] args)
{
    if (args is not ["inspect-msix-manifest"] || !Console.IsInputRedirected)
        return InvalidArguments();

    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    var buffer = new byte[MsixManifestSummary.MaximumBytes + 1];
    try
    {
        using var input = Console.OpenStandardInput();
        int received = 0;
        while (received < buffer.Length)
        {
            int read = await input.ReadAsync(buffer.AsMemory(received), deadline.Token);
            if (read == 0) break;
            received += read;
        }
        var result = MsixManifestSummary.CreateReport(MsixManifestReadStatus.Read,
            buffer.AsMemory(0, received), DateTimeOffset.UtcNow);
        Console.WriteLine(JsonSerializer.Serialize(result, ReportWriter.Json));
        return 0;
    }
    catch (Exception ex) when (ex is IOException or OperationCanceledException)
    {
        Console.Error.WriteLine("Supplied manifest was unavailable or timed out.");
        return 2;
    }
    finally { CryptographicOperations.ZeroMemory(buffer); }
}

static async Task<int> InspectConfigurationAsync(string[] args)
{
    if (args is ["inspect-config", "--list-rules"])
    {
        Console.WriteLine(JsonSerializer.Serialize(ConfigurationInference.Catalog, ReportWriter.Json));
        return 0;
    }
    if (args.Length is not (3 or 5) || args[1] != "--format" ||
        args.Length == 5 && (args[3] != "--output" || string.IsNullOrWhiteSpace(args[4])) ||
        !Console.IsInputRedirected)
        return InvalidArguments();
    InferenceInput? format = ParseInferenceInput(args[2]);
    if (format is null) return InvalidArguments();
    if (args.Length == 5 && !OperatingSystem.IsWindows()) return UnsupportedPlatform();
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    try
    {
        using var input = Console.OpenStandardInput();
        var result = await ReadOneConfigurationAsync(format.Value, input, deadline.Token);
        if (args.Length == 3)
            Console.WriteLine(JsonSerializer.Serialize(result, ReportWriter.Json));
        else if (OperatingSystem.IsWindows())
        {
            var now = DateTimeOffset.UtcNow;
            var status = result.Coverage == "Evaluated" ? RunStatus.Success : RunStatus.Partial;
            var collection = new Collection(status,
                "Explicitly supplied configuration or text; matches are not effective settings, safety verdicts or proof of storage.",
                ScopedIisFolderScan.InferenceObservations(result, "suppliedConfiguration", now).ToArray());
            var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "supplied-input", "config-inference",
                now, now, status, [new(Guid.NewGuid(), new("13", "Application configuration"), now, now, 0, collection)]);
            var folder = CreatePrivateDirectory(ValidateOutputParent(args[4]), report.ScanId);
            ReportWriter.Write(report, folder);
            Console.WriteLine(JsonSerializer.Serialize(new { report.ScanId, report.Status, output = folder.FullName }, ReportWriter.Json));
        }
        return result.Coverage == "Evaluated" ? 0 : 1;
    }
    catch (OperationCanceledException) when (deadline.IsCancellationRequested)
    {
        Console.Error.WriteLine("Configuration input deadline exceeded.");
        return 2;
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
        System.Security.SecurityException or NotSupportedException)
    {
        Console.Error.WriteLine("Configuration input or private report output is unavailable.");
        return 4;
    }
}

static InferenceInput? ParseInferenceInput(string name) => name switch
{
    "json" => InferenceInput.Json,
    "xml" => InferenceInput.Xml,
    "text" => InferenceInput.Text,
    _ => null
};

static async Task<InferenceResult> ReadOneConfigurationAsync(InferenceInput format, Stream input, CancellationToken token)
{
    var buffer = new byte[ConfigurationInference.MaximumBytes + 1];
    try
    {
        int received = 0;
        while (received < buffer.Length)
        {
            int read = await input.ReadAsync(buffer.AsMemory(received), token);
            if (read == 0) break;
            received += read;
        }
        var bytes = buffer.AsMemory(0, received);
        int start = bytes.Span.StartsWith(new byte[] { 0xef, 0xbb, 0xbf }) ? 3 : 0;
        if (bytes.Span[start..].StartsWith("%PDF-"u8))
            return new("UnsupportedFormat", format, ConfigurationInference.Catalog.Count, []);
        return ConfigurationInference.Check(format, bytes);
    }
    finally { CryptographicOperations.ZeroMemory(buffer); }
}

static int ValidateWorkbook(string path)
{
    CoverageWorkbookIntegrityResult result;
    try
    {
        var directory = ReportDirectory(path);
        for (DirectoryInfo? ancestor = directory; ancestor is not null; ancestor = ancestor.Parent)
            if (!ancestor.Exists || ancestor.Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new IOException("Invalid workbook export directory.");

        result = CoverageWorkbookIntegrity.Validate(
            ReadWorkbookExportEntry(directory, "manifest.json", CoverageWorkbookIntegrity.MaximumManifestBytes),
            ReadWorkbookExportEntry(directory, "checksums.sha256", CoverageWorkbookIntegrity.MaximumChecksumsBytes),
            ReadWorkbookExportEntry(directory, CoverageWorkbookIntegrity.WorkbookFileName, CoverageWorkbookIntegrity.MaximumWorkbookBytes));
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
        System.Security.SecurityException or NotSupportedException)
    {
        result = new(false, "WorkbookExportReadFailed");
    }

    Console.WriteLine(JsonSerializer.Serialize(result, ReportWriter.Json));
    return result.Valid ? 0 : 4;
}

static byte[] ReadWorkbookExportEntry(DirectoryInfo directory, string filename, int maximum)
{
    // Do not open files outside the fixed allowlist, follow obvious links, or read unbounded bytes.
    var file = new FileInfo(Path.Combine(directory.FullName, filename));
    if (!file.Exists || (file.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device)) != 0 ||
        file.Length is < 1 || file.Length > maximum)
        throw new IOException("Invalid workbook export file.");

    using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read);
    if (stream.Length is < 1 || stream.Length > maximum)
        throw new IOException("Invalid workbook export file size.");
    var buffer = new byte[(int)stream.Length];
    stream.ReadExactly(buffer);
    if (stream.ReadByte() != -1)
        throw new IOException("Workbook export file grew during validation.");
    return buffer;
}

static int ReviewReport(string[] args)
{
    string? path = null;
    string? format = null;
    string? outputParent = null;
    for (int i = 1; i < args.Length; i++)
    {
        switch (args[i])
        {
            case "--report" when path is null && i + 1 < args.Length:
                path = args[++i];
                break;
            case "--format" when format is null && i + 1 < args.Length:
                format = args[++i];
                break;
            case "--output" when outputParent is null && i + 1 < args.Length:
                outputParent = args[++i];
                break;
            default:
                return InvalidArguments();
        }
    }

    if (string.IsNullOrWhiteSpace(path) || path.StartsWith("--", StringComparison.Ordinal) ||
        format is not (null or "json" or "coverage-csv" or "coverage-text" or "coverage-ndjson" or
            "coverage-xlsx" or "coverage-hardware-xlsx") ||
        (format is "coverage-xlsx" or "coverage-hardware-xlsx") != (outputParent is not null) ||
        (outputParent is not null && (string.IsNullOrWhiteSpace(outputParent) ||
            outputParent.StartsWith("--", StringComparison.Ordinal))))
        return InvalidArguments();

    bool export = format is "coverage-csv" or "coverage-text" or "coverage-ndjson" or "coverage-xlsx" or "coverage-hardware-xlsx";
    if (TryReportDirectory(path) is not { } directory)
        return WriteReviewError("InvalidReportDirectory", export);

    var loaded = ReportValidator.LoadSnapshot(directory);
    if (loaded.Report is not { } report)
        return WriteReviewError(loaded.Validation.Code, export);
    if (ReportReviewSummary.TryCreate(report) is not { } coverage)
        return WriteReviewError("InvalidReviewCoverage", export);

    if (format is "coverage-xlsx" or "coverage-hardware-xlsx")
    {
        bool includeHardware = format == "coverage-hardware-xlsx";
        if (loaded.Classification is not { } classification)
            return WriteReviewError("InvalidReviewCoverage", true);
        if (ModuleCoverageWorkbook.TryRender(report, classification, includeHardware) is not { } workbook)
            return WriteReviewError(includeHardware ? "NoEligibleHardwareEvidence" : "InvalidReviewCoverage", true);

        return SaveReviewWorkbook(outputParent!, classification, workbook);
    }

    if (export)
    {
        string? rows = format switch
        {
            "coverage-csv" => ModuleCoverageCsv.TryRender(report),
            "coverage-text" => ModuleCoverageText.TryRender(report),
            "coverage-ndjson" => ModuleCoverageJsonLines.TryRender(report),
            _ => null
        };
        if (rows is null)
            return WriteReviewError("InvalidReviewCoverage", export);
        Console.Write(rows);
        return 0;
    }

    const decimal warningPercent = 15;
    const decimal criticalPercent = 5;
    var storage = StorageHealthSummary.Summarize(ReviewCapacityObservations(report, "04", signed: true),
        warningPercent, criticalPercent);
    var memory = MemoryCapacityHealth.Assess(ReviewCapacityObservations(report, "03", signed: false),
        warningPercent, criticalPercent).Status;

    Console.WriteLine(JsonSerializer.Serialize(new
    {
        Code = "Valid",
        loaded.Classification,
        Coverage = coverage,
        Capacity = new { WarningPercent = warningPercent, CriticalPercent = criticalPercent, Storage = storage, Memory = memory }
    }, ReportWriter.Json));
    return 0;
}

static int SaveReviewWorkbook(string outputParent, string classification, byte[] workbook)
{
    try
    {
        const string filename = "module-coverage.xlsx";
        var parent = ReportDirectory(outputParent);
        for (DirectoryInfo? ancestor = parent; ancestor is not null; ancestor = ancestor.Parent)
            if (!ancestor.Exists || ancestor.Attributes.HasFlag(FileAttributes.ReparsePoint))
                return WriteReviewError("InvalidExportDirectory", true);

        DirectoryInfo destination;
        if (OperatingSystem.IsWindows())
        {
            destination = CreatePrivateDirectory(parent, Guid.NewGuid());
        }
        else
        {
            const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite |
                UnixFileMode.UserExecute;
            var fullPath = Path.Combine(parent.FullName, $"EMI-{Guid.NewGuid():N}");
            destination = Directory.CreateDirectory(fullPath, ownerOnly);
            if (destination.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                File.GetUnixFileMode(fullPath) != ownerOnly)
                return WriteReviewError("InvalidExportDirectory", true);
        }

        string digest = Convert.ToHexStringLower(SHA256.HashData(workbook));
        // New protected folder, fixed filenames, no update or replacement of an existing file.
        WriteNew(filename, workbook);
        WriteNew("checksums.sha256", Encoding.ASCII.GetBytes($"{digest}  {filename}\n"));
        WriteNew("manifest.json", JsonSerializer.SerializeToUtf8Bytes(new
        {
            FormatVersion = "1.0", Classification = classification,
            Artifact = new { Path = filename, SizeBytes = workbook.Length, Sha256 = digest }
        }, ReportWriter.Json));
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            Code = "Exported", Classification = classification, Output = destination.FullName
        }, ReportWriter.Json));
        return 0;

        void WriteNew(string filename, byte[] contents)
        {
            using var stream = new FileStream(Path.Combine(destination.FullName, filename),
                FileMode.CreateNew, FileAccess.Write, FileShare.None);
            stream.Write(contents);
            stream.Flush(flushToDisk: true);
        }
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
        System.Security.SecurityException or NotSupportedException)
    {
        return WriteReviewError("ExportWriteFailed", true);
    }
}

static IReadOnlyList<Observation> ReviewCapacityObservations(ScanReport report, string moduleId, bool signed)
{
    if (report.Status is not (RunStatus.Success or RunStatus.Partial))
        return [];
    var run = report.Runs.FirstOrDefault(run => run.Collector.Id == moduleId);
    if (run?.Result.Status is not (RunStatus.Success or RunStatus.Partial))
        return [];

    // A verified, deserialized snapshot represents values as JSON elements.
    // Normalize only the capacity fields consumed by these assessments.
    return run.Result.Observations.Select(observation =>
    {
        if (observation.Value is not JsonElement { ValueKind: JsonValueKind.Number } number)
            return observation;
        if (signed && observation.Field is ("capacity" or "free") && number.TryGetInt64(out long bytes))
            return observation with { Value = bytes };
        if (!signed && observation.Field is ("usablePhysical" or "availablePhysical") &&
            number.TryGetUInt64(out ulong physicalBytes))
            return observation with { Value = physicalBytes };
        return observation;
    }).ToArray();
}

static int WriteReviewError(string code, bool export)
{
    var output = export ? Console.Error : Console.Out;
    output.WriteLine(JsonSerializer.Serialize(new { Code = code }, ReportWriter.Json));
    return 4;
}

static int CompareReports(string[] args)
{
    string? baselinePath = null;
    string? currentPath = null;
    bool sameMachineConfirmed = false;
    bool summaryOnly = false;
    for (int i = 1; i < args.Length; i++)
    {
        switch (args[i])
        {
            case "--baseline" when baselinePath is null && i + 1 < args.Length:
                baselinePath = args[++i];
                break;
            case "--current" when currentPath is null && i + 1 < args.Length:
                currentPath = args[++i];
                break;
            case "--confirm-same-machine" when !sameMachineConfirmed:
                sameMachineConfirmed = true;
                break;
            case "--summary-only" when !summaryOnly:
                summaryOnly = true;
                break;
            default:
                return InvalidArguments();
        }
    }

    if (!sameMachineConfirmed || string.IsNullOrWhiteSpace(baselinePath) || string.IsNullOrWhiteSpace(currentPath))
        return InvalidArguments();

    var baseline = TryReportDirectory(baselinePath);
    var current = TryReportDirectory(currentPath);
    SnapshotBundleComparison result = baseline is null
        ? new("InvalidReportDirectory", SnapshotInput.Baseline)
        : current is null
            ? new("InvalidReportDirectory", SnapshotInput.Current)
            : SnapshotBundles.Compare(baseline, current, sameMachineConfirmed);
    if (summaryOnly)
    {
        var summary = result.Changes is { } changes
            ? SnapshotDriftOverview.Summarize(new(SnapshotCompatibilityResult.Eligible, changes.Fields))
            : null;
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            result.Code,
            result.FailedInput,
            Classification = result.Changes?.Classification,
            // The public CLI allowlist must not grow when reporting models gain internal metrics.
            Summary = summary is null ? null : new
            {
                summary.Compatibility,
                summary.Added,
                summary.Removed,
                summary.Modified,
                summary.Unchanged,
                summary.Unknown,
                summary.Ambiguous,
                summary.HasConfirmedChanges,
                summary.HasComparableFields,
                summary.HasUncertainFields
            }
        }, ReportWriter.Json));
    }
    else
    {
        Console.WriteLine(JsonSerializer.Serialize(result, ReportWriter.Json));
    }
    return result.Changes is not null ? 0 : 4;
}

static DirectoryInfo? TryReportDirectory(string path)
{
    try
    {
        return ReportDirectory(path);
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
        System.Security.SecurityException or NotSupportedException)
    {
        return null;
    }
}

static DirectoryInfo ReportDirectory(string path) =>
    OperatingSystem.IsWindows() ? ValidateOutputParent(path) : new DirectoryInfo(path);

static int InvalidArguments()
{
    Console.Error.WriteLine("Invalid arguments. Run emi --help.");
    return 2;
}

static int UnsupportedPlatform()
{
    Console.Error.WriteLine("Live collection requires Windows.");
    return 5;
}

static string MachineId() => Convert.ToHexStringLower(
    SHA256.HashData(Encoding.UTF8.GetBytes(Environment.MachineName.ToUpperInvariant())));

[SupportedOSPlatform("windows")]
static DirectoryInfo ValidateOutputParent(string path)
{
    if (string.IsNullOrWhiteSpace(path))
        throw new ArgumentException("An output directory is required.");
    var parent = new DirectoryInfo(Path.GetFullPath(path));
    var root = parent.Root.FullName;
    if (root.Length != 3 || root[1] != ':' || new DriveInfo(root).DriveType != DriveType.Fixed)
        throw new IOException("Reports require a fixed local drive.");
    for (DirectoryInfo? current = parent; current is not null; current = current.Parent)
    {
        if (!current.Exists || current.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("Output directory is missing or is a reparse point.");
    }

    return parent;
}

[SupportedOSPlatform("windows")]
static DirectoryInfo CreatePrivateDirectory(DirectoryInfo parent, Guid scanId)
{
    using var identity = WindowsIdentity.GetCurrent();
    var user = identity.User ?? throw new UnauthorizedAccessException();
    var directory = new DirectoryInfo(Path.Combine(parent.FullName, $"EMI-{scanId:N}"));
    if (Directory.Exists(directory.FullName) || File.Exists(directory.FullName))
        throw new IOException("Report destination already exists.");

    var security = new DirectorySecurity();
    security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
    security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None, AccessControlType.Allow));
    directory.Create(security);

    var actual = directory.GetAccessControl();
    var rules = actual.GetAccessRules(includeExplicit: true, includeInherited: true,
        targetType: typeof(SecurityIdentifier));
    if (directory.Attributes.HasFlag(FileAttributes.ReparsePoint) || !actual.AreAccessRulesProtected ||
        rules.Count != 1 || rules[0] is not FileSystemAccessRule rule || !rule.IdentityReference.Equals(user) ||
        rule.AccessControlType != AccessControlType.Allow || rule.FileSystemRights != FileSystemRights.FullControl ||
        rule.InheritanceFlags != (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit) ||
        rule.PropagationFlags != PropagationFlags.None || rule.IsInherited)
        throw new UnauthorizedAccessException();

    return directory;
}

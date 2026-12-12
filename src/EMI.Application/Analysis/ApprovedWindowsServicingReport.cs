using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record SuppliedWindowsServicingEvidence(Guid Scope, Collection OperatingSystem,
    WindowsClientChannel Channel, DateTimeOffset ChannelObservedAt);

/// <summary>Projects dated published Windows client release evidence, not machine support, entitlement, or update readiness.</summary>
public static class ApprovedWindowsServicingReport
{
    private const int MaximumObservations = 128;
    private const string Registry = @"Registry:HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private const string PublishedSource = "Microsoft Windows Release Health and Lifecycle (pinned offline)";
    private const string CoverageText = "Published Windows client GA windows only. No latest installed patch, update entitlement, ESU, activation or operational support is inferred.";

    public static Collection Project(Guid approvedScope, SuppliedWindowsServicingEvidence supplied, DateOnly asOf)
    {
        ArgumentNullException.ThrowIfNull(supplied);
        ArgumentNullException.ThrowIfNull(supplied.OperatingSystem);
        if (approvedScope == Guid.Empty || supplied.Scope != approvedScope || asOf == default || supplied.ChannelObservedAt == default)
            return new(RunStatus.Partial, CoverageText, [], "WindowsServicingScopeNotApproved");
        var observed = supplied.OperatingSystem.Observations;
        if (observed.Count > MaximumObservations)
            return new(RunStatus.Partial, CoverageText, [], "WindowsServicingEvidenceLimit");
        var at = supplied.ChannelObservedAt.ToUniversalTime();
        const string entity = "windows.servicing.publishedClient";
        const string identity = "Supplied normalized OS runtime and registry agreement with approved channel";
        string evidence = "Matched";
        WindowsClientLifecycleAssessment assessment = default;
        if (supplied.Channel != WindowsClientChannel.GeneralAvailability)
            evidence = "ChannelNotSupportedOrUnknown";
        else if (supplied.OperatingSystem.Status is not (RunStatus.Success or RunStatus.Partial))
            evidence = "OsEvidenceUnavailable";
        else
        {
            var runtime = Row("version", "Environment.OSVersion", "Observed");
            var build = Row("registryBuildNumber", Registry + @"\CurrentBuild", "Configured");
            var installation = Row("registryDeclaredInstallationFamily", Registry + @"\InstallationType", "Inferred");
            var release = Row("DisplayVersion", Registry + @"\DisplayVersion", "Configured");
            var edition = Row("EditionID", Registry + @"\EditionID", "Configured");
            if (runtime?.Value is not string { Length: > 0 and <= 32 } rawVersion ||
                !Version.TryParse(rawVersion, out var version) || version.Major != 10 || version.Minor != 0 ||
                build?.Value is not int configuredBuild || installation?.Value is not "Client" ||
                release?.Value is not string { Length: 4 } label || edition?.Value is not string { Length: > 0 and <= 32 } editionId)
                evidence = "ClientIdentityUnavailable";
            else if (version.Build != configuredBuild)
                evidence = "RuntimeRegistryBuildConflict";
            else
            {
                WindowsClientEditionFamily? family = editionId switch
                {
                    "Core" or "CoreN" or "CoreSingleLanguage" or "Professional" or "ProfessionalN" or
                    "ProfessionalEducation" or "ProfessionalWorkstation" => WindowsClientEditionFamily.HomeOrPro,
                    "Enterprise" or "EnterpriseN" or "Education" or "EducationN" => WindowsClientEditionFamily.EnterpriseOrEducation,
                    _ => null
                };
                assessment = configuredBuild == 19045
                    ? WindowsClientLifecycle.AssessWindows10(label, configuredBuild, family, supplied.Channel, asOf)
                    : WindowsClientLifecycle.AssessWindows11(label, configuredBuild, family, supplied.Channel, asOf);
                if (assessment.State == PublishedServicingState.Unknown)
                    evidence = "ReleaseOrEditionNotInTable";
            }
        }

        return new(assessment.State == PublishedServicingState.Unknown ? RunStatus.Partial : RunStatus.Success, CoverageText,
            [
                Add("identityCoverage", evidence, identity),
                Add("assessmentDateUtc", Date(asOf), PublishedSource),
                Add("publishedServicingState", assessment.State.ToString(), PublishedSource),
                Add("publishedAvailableFrom", Date(assessment.AvailableFrom), PublishedSource),
                Add("publishedEndOfUpdates", Date(assessment.EndOfUpdates), PublishedSource),
                Add("publishedTableRevision", Date(assessment.SourceRevision), PublishedSource)
            ]);

        Observation? Row(string field, string source, string type)
        {
            var matches = observed.Where(item => item.Entity == "os" && item.Field == field).Take(2).ToArray();
            if (matches.Length != 1 || matches[0].Source != source || matches[0].ValueStatus != "Present" ||
                matches[0].EvidenceType != type || matches[0].ObservedAtUtc == default ||
                (matches[0].ObservedAtUtc - at).Duration() > TimeSpan.FromMinutes(10))
                return null;
            return matches[0];
        }
        Observation Add(string field, string? value, string source) => new(entity, field, value, source, at,
            ValueStatus: value is null ? "NotCollected" : "Present", EvidenceType: "Inferred",
            Classification: DataClassification.Restricted);
        static string? Date(DateOnly? value) => value?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    }
}

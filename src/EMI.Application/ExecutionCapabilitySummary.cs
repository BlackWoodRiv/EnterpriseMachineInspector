using EMI.Domain;

namespace EMI.Application;

public enum LocalCapabilityState { Available, Missing, AccessDenied, PlatformUnavailable, Unknown }

public sealed record LocalCapabilityResult(string Capability, LocalCapabilityState State);

public sealed record ExecutionCapabilitySummary(
    bool PlatformSupported, IReadOnlyList<LocalCapabilityResult> LocalCapabilities,
    bool ScopedFileMetadataRequiresConsent)
{
    // Includes the bounded privilege inventory (up to 515 rows), local context and probes.
    private const int MaximumObservations = 1024;
    private static readonly string[] KnownCapabilities = ["registryRead", "serviceEnumeration", "machineRootStoreRead"];

    /// <summary>
    /// Projects fixed permission probes to typed states. This summary cannot authorize a scoped
    /// operation, inspect a requested resource, infer broader access, or request elevation.
    /// </summary>
    public static ExecutionCapabilitySummary Create(bool platformSupported, Collection? evidence = null)
    {
        if (!platformSupported || evidence?.Status == RunStatus.NotSupported)
            return new(false, Array.AsReadOnly(KnownCapabilities.Select(id =>
                new LocalCapabilityResult(id, LocalCapabilityState.PlatformUnavailable)).ToArray()), true);

        var validEvidence = evidence is { Observations.Count: <= MaximumObservations }
            ? evidence.Observations.Take(MaximumObservations + 1).ToArray() : [];
        if (validEvidence.Length > MaximumObservations ||
            (evidence is not null && validEvidence.Length != evidence.Observations.Count))
            validEvidence = [];
        var probes = validEvidence.Where(item => item is { Entity: "capability" } &&
            KnownCapabilities.Contains(item.Field, StringComparer.Ordinal)).ToLookup(item => item.Field, StringComparer.Ordinal);
        return new(true, Array.AsReadOnly(KnownCapabilities.Select(id =>
        {
            var rows = probes[id].Take(2).ToArray();
            LocalCapabilityState state = rows is [{ ValueStatus: "Present", Value: string status }] ? status switch
            {
                "Available" => LocalCapabilityState.Available,
                "Missing" => LocalCapabilityState.Missing,
                "AccessDenied" => LocalCapabilityState.AccessDenied,
                "NotSupported" => LocalCapabilityState.PlatformUnavailable,
                _ => LocalCapabilityState.Unknown
            } : LocalCapabilityState.Unknown;
            return new LocalCapabilityResult(id, state);
        }).ToArray()), true);
    }
}

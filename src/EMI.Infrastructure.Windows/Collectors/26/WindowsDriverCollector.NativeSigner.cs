using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsDriverCollector
{
    private readonly bool includeDriverSigners;
    public const int NativeSignerRowLimit = 1024;
    private const string NativeSignerSource = "Local Win32_PnPSignedDriver WMI metadata";

    internal sealed record NativeSignerRecord(object? InfName, object? Provider, object? Version,
        object? IsSigned, object? Signer);

    internal static Observation[] NativeSignerFields(int ordinal, NativeSignerRecord record, DateTimeOffset at)
    {
        string entity = $"signedPackage:{ordinal}";
        string? inf = record.InfName as string;
        bool validInf = inf is { Length: > 4 and <= 128 } &&
            inf.EndsWith(".inf", StringComparison.OrdinalIgnoreCase) &&
            inf[..^4].All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.') &&
            inf[0] != '.';
        string? provider = record.Provider as string;
        string? version = record.Version as string;
        string? signer = record.Signer as string;
        bool? signed = record.IsSigned is bool flag ? flag : null;
        bool conflict = signed == false && !string.IsNullOrWhiteSpace(signer);
        string? parsedVersion = version is { Length: > 0 and <= 48 } &&
            Version.TryParse(version, out var parsed) ? parsed.ToString() : null;
        bool validSigner = signed == true && IsValidPublisherLabel(signer);

        return [
            Field("reportedInfName", validInf ? inf : null, record.InfName),
            Field("reportedPackageProvider", IsValidPublisherLabel(provider) ? provider : null, record.Provider),
            Field("reportedPackageVersion", parsedVersion, record.Version),
            Field("wmiReportedSigned", conflict ? null : signed, record.IsSigned),
            Field("wmiReportedSigner", validSigner ? signer : null, record.Signer),
            new(entity, "signatureVerification", "NotPerformed", NativeSignerSource, at,
                EvidenceType: "NotChecked", Classification: DataClassification.Restricted)
        ];

        Observation Field(string field, object? value, object? raw) =>
            new(entity, field, value, NativeSignerSource, at.ToUniversalTime(),
                ValueStatus: value is not null ? "Present" : raw is null ? "Missing" : "Unresolved",
                EvidenceType: value is null ? "NotChecked" : "Observed",
                Classification: DataClassification.Restricted);
    }

    internal static void AppendNativeSignerSample(List<Observation> rows, DateTimeOffset approved,
        TimeProvider clock, CancellationToken token, Func<CancellationToken, IEnumerable<NativeSignerRecord>> read)
    {
        int count = 0;
        string coverage = "NotCollected";
        bool incomplete = false;
        DateTimeOffset previous = approved;
        bool Active()
        {
            token.ThrowIfCancellationRequested();
            var at = clock.GetUtcNow();
            if (at < previous || at < approved || at - approved >= TimeSpan.FromMinutes(2)) return false;
            previous = at;
            return true;
        }

        try
        {
            if (!Active()) coverage = "ApprovalExpired";
            else
            {
                using var iterator = read(token).GetEnumerator();
                while (true)
                {
                    if (!Active()) { coverage = "ApprovalExpired"; break; }
                    bool moved = iterator.MoveNext();
                    if (!Active()) { coverage = "ApprovalExpired"; break; }
                    if (!moved)
                    {
                        coverage = count == 0 ? "NoRecords" : incomplete ? "Partial" : "Observed";
                        break;
                    }
                    if (count >= NativeSignerRowLimit) { coverage = "LimitExceeded"; break; }
                    var fields = NativeSignerFields(count, iterator.Current, previous);
                    if (!Active()) { coverage = "ApprovalExpired"; break; }
                    incomplete |= fields.Any(field => field.ValueStatus != "Present");
                    rows.AddRange(fields);
                    count++;
                }
            }
        }
        catch (UnauthorizedAccessException) { coverage = "NotAccessible"; }
        catch (System.Security.SecurityException) { coverage = "NotAccessible"; }
        catch (NotSupportedException) { coverage = "NotSupported"; }
        catch (COMException ex)
        {
            coverage = unchecked((uint)ex.ErrorCode) is 0x80070005 or 0x80041003 ? "NotAccessible" :
                unchecked((uint)ex.ErrorCode) is 0x80041010 or 0x8004100E ? "NotSupported" : "ReadFailed";
        }
        catch (Exception ex) when (ex is IOException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
        { coverage = "ReadFailed"; }

        token.ThrowIfCancellationRequested();
        var ended = clock.GetUtcNow();
        if (ended < previous || ended < approved || ended - approved >= TimeSpan.FromMinutes(2))
            coverage = "ApprovalExpired";
        rows.Add(new("localDrivers:coverage", "nativeSignerSampleCoverage", coverage, NativeSignerSource,
            ended.ToUniversalTime(), EvidenceType: "Inferred", Classification: DataClassification.Restricted));
        rows.Add(new("localDrivers:coverage", "nativeSignerSampleRows", count, NativeSignerSource,
            ended.ToUniversalTime(), "count", EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }

    private static IEnumerable<NativeSignerRecord> ReadNativeSignerRecords(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        return ReadWindowsSignerRecords(token);
    }

    [SupportedOSPlatform("windows")]
    private static IEnumerable<NativeSignerRecord> ReadWindowsSignerRecords(CancellationToken token)
    {
        object? locator = null, services = null, results = null;
        try
        {
            token.ThrowIfCancellationRequested();
            var type = Type.GetTypeFromProgID("WbemScripting.SWbemLocator") ?? throw new PlatformNotSupportedException();
            locator = Activator.CreateInstance(type) ?? throw new PlatformNotSupportedException();
            services = ((dynamic)locator).ConnectServer(".", @"root\cimv2");
            token.ThrowIfCancellationRequested();
            // https://learn.microsoft.com/en-us/previous-versions/windows/desktop/whqlprov/win32-pnpsigneddriver
            results = ((dynamic)services!).ExecQuery(
                "SELECT InfName, DriverProviderName, DriverVersion, IsSigned, Signer FROM Win32_PnPSignedDriver",
                "WQL", 48);
            foreach (object row in (System.Collections.IEnumerable)results!)
            {
                NativeSignerRecord record;
                try
                {
                    token.ThrowIfCancellationRequested();
                    dynamic item = row;
                    record = new NativeSignerRecord(item.InfName, item.DriverProviderName, item.DriverVersion,
                        item.IsSigned, item.Signer);
                }
                finally { ReleaseSignerCom(row); }
                yield return record;
            }
        }
        finally { ReleaseSignerCom(results); ReleaseSignerCom(services); ReleaseSignerCom(locator); }
    }

    [SupportedOSPlatform("windows")]
    private static void ReleaseSignerCom(object? value)
    {
        if (value is not null && Marshal.IsComObject(value)) _ = Marshal.ReleaseComObject(value);
    }
}

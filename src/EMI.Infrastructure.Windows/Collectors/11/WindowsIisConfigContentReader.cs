using System.Security.Cryptography;
using System.Text.Json;
using System.Xml;
using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

public enum IisConfigContentKind { WebConfig, AppSettings }
public enum IisDeclaredLogLevel { Trace, Debug, Information, Warning, Error, Critical, None }
public readonly record struct IisSafeConfigFinding(string Coverage, bool? Debug = null, IisDeclaredLogLevel? Logging = null)
{
    public InferenceResult? Inference { get; init; }
}

/// <summary>Reads separately approved bounded configuration files and emits only recognized setting categories.</summary>
public static class WindowsIisConfigContentReader
{
    public const int MaximumBytes = 32 * 1024;

    private static string FileName(IisConfigContentKind kind) => kind switch
    {
        IisConfigContentKind.WebConfig => "web.config",
        IisConfigContentKind.AppSettings => "appsettings.json",
        _ => throw new ArgumentOutOfRangeException(nameof(kind))
    };

    public static OperationRequest Request(Guid operation, IisMetadataFolder folder, IisConfigContentKind kind)
    {
        if (operation == Guid.Empty || folder.Role != IisMetadataFolderRole.ApplicationRoot ||
            !WindowsIisFolderMetadataReader.TryNormalize(folder.Path, out string root))
            throw new ArgumentException("Expected an exact approved application root.");
        return new(new(operation, "11", ScopedOperation.FileContent, root + "\\" + FileName(kind)),
            new(OperationBudgetUnit.Bytes, MaximumBytes));
    }

    public static IisSafeConfigFinding Read(IScopedOperationAuthorizer authorizer, Guid operation,
        IisMetadataFolder folder, IisConfigContentKind kind, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        token.ThrowIfCancellationRequested();
        var request = Request(operation, folder, kind);
        if (authorizer.TryCharge(request).Decision != OperationConsentResult.Approved)
            return new("NotAuthorized");
        token.ThrowIfCancellationRequested();
        _ = WindowsIisFolderMetadataReader.TryNormalize(folder.Path, out string root);
        try
        {
            using var boundary = WindowsDirectoryBoundary.OpenApprovedRoot(root);
            using var handle = boundary.OpenScopedIisConfig(FileName(kind));
            long length = WindowsDirectoryBoundary.ScopedIisConfigLength(handle);
            if (length > MaximumBytes)
                return new("LimitExceeded");
            var buffer = new byte[(int)length];
            try
            {
                using var input = new FileStream(handle, FileAccess.Read, bufferSize: 1, isAsync: false);
                input.ReadExactly(buffer);
                token.ThrowIfCancellationRequested();
                if (WindowsDirectoryBoundary.ScopedIisConfigLength(handle) != length)
                    return new("UnavailableOrUnsafeFile");
                return Check(kind, buffer) with
                {
                    Inference = ConfigurationInference.Check(
                        kind == IisConfigContentKind.WebConfig ? InferenceInput.Xml : InferenceInput.Json, buffer)
                };
            }
            finally { CryptographicOperations.ZeroMemory(buffer); }
        }
        catch (UnauthorizedAccessException) { return new("AccessDenied"); }
        catch (NotSupportedException) { return new("Unsupported"); }
        catch (IOException) { return new("UnavailableOrUnsafeFile"); }
    }

    public static IisSafeConfigFinding Check(IisConfigContentKind kind, ReadOnlyMemory<byte> bytes)
    {
        _ = FileName(kind);
        if (bytes.Length > MaximumBytes) return new("LimitExceeded");
        if (bytes.IsEmpty) return new("Empty");
        try
        {
            if (kind == IisConfigContentKind.AppSettings)
                return ReadJson(bytes);
            // XML reads the bounded in-memory bytes; DTD or external resolution is never enabled.
            if (!System.Runtime.InteropServices.MemoryMarshal.TryGetArray(bytes, out var data) || data.Array is null)
                return new("Unsupported");
            using var stream = new MemoryStream(data.Array, data.Offset, data.Count, writable: false);
            return ReadXml(stream);
        }
        catch (JsonException) { return new("Malformed"); }
        catch (XmlException) { return new("Malformed"); }
    }

    private static IisSafeConfigFinding ReadJson(ReadOnlyMemory<byte> bytes)
    {
        if (bytes.Span.StartsWith(new byte[] { 0xEF, 0xBB, 0xBF })) bytes = bytes[3..];
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions
        {
            MaxDepth = 16, AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip
        });
        JsonElement current = document.RootElement;
        foreach (var key in new[] { "Logging", "LogLevel", "Default" })
        {
            if (current.ValueKind != JsonValueKind.Object) return new("InvalidDeclaration");
            JsonElement next = default;
            foreach (var property in current.EnumerateObject())
            {
                if (!property.Name.Equals(key, StringComparison.OrdinalIgnoreCase)) continue;
                if (next.ValueKind != JsonValueKind.Undefined) return new("Ambiguous");
                next = property.Value;
            }
            if (next.ValueKind == JsonValueKind.Undefined) return new("NotDeclared");
            current = next;
        }
        if (current.ValueKind != JsonValueKind.String) return new("InvalidDeclaration");
        foreach (var level in Enum.GetValues<IisDeclaredLogLevel>())
            if (current.ValueEquals(level.ToString()))
                return new("Declared", Logging: level);
        return new("InvalidDeclaration");
    }

    private static IisSafeConfigFinding ReadXml(Stream stream)
    {
        using var reader = XmlReader.Create(stream, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaximumBytes
        });
        if (reader.MoveToContent() != XmlNodeType.Element || reader.Name != "configuration" || reader.NamespaceURI.Length != 0)
            return new("InvalidDeclaration");
        if (reader.GetAttribute("configSource") is not null) return new("ExternalDeclaration");
        bool systemWeb = false;
        int webSections = 0, declarations = 0;
        bool? debug = null;
        while (reader.Read())
        {
            if (reader.Depth == 1)
            {
                systemWeb = reader.NodeType == XmlNodeType.Element && reader.Name == "system.web" &&
                    reader.NamespaceURI.Length == 0;
                if (systemWeb && ++webSections > 1) return new("Ambiguous");
                if (systemWeb && reader.GetAttribute("configSource") is not null) return new("ExternalDeclaration");
            }
            if (reader.Depth != 2 || !systemWeb || reader.NodeType != XmlNodeType.Element ||
                reader.Name != "compilation" || reader.NamespaceURI.Length != 0)
                continue;
            if (++declarations > 1) return new("Ambiguous");
            if (reader.GetAttribute("configSource") is not null) return new("ExternalDeclaration");
            var flag = reader.GetAttribute("debug");
            if (flag is not null)
            {
                if (!bool.TryParse(flag, out bool parsed)) return new("InvalidDeclaration");
                debug = parsed;
            }
        }
        return debug.HasValue ? new("Declared", debug) : new("NotDeclared");
    }
}

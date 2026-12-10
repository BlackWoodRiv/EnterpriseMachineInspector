using System.Xml;

namespace EMI.Application.Analysis;

/// <summary>Classifies only the enabled flag of a supplied, inert IIS redirection declaration.</summary>
internal static class ApprovedIisSharedConfigurationDeclaration
{
    internal const int MaximumCharacters = 16 * 1024;

    internal static string Classify(string? xml)
    {
        if (xml is null || xml.Length == 0)
            return "Missing";
        if (xml.Length > MaximumCharacters)
            return "LimitExceeded";
        if (string.IsNullOrWhiteSpace(xml))
            return "Missing";

        try
        {
            using var input = new StringReader(xml);
            using var reader = XmlReader.Create(input, new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = MaximumCharacters,
                IgnoreWhitespace = true
            });
            if (reader.MoveToContent() != XmlNodeType.Element || reader.Name != "configuration" ||
                reader.NamespaceURI.Length != 0 || reader.GetAttribute("configSource") is not null)
                return "Unsupported";
            string? state = null;
            while (reader.Read())
            {
                if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.SignificantWhitespace)
                    return "Unsupported";
                if (reader.NodeType != XmlNodeType.Element)
                    continue;
                if (reader.Depth != 1 || reader.Name != "configurationRedirection" ||
                    reader.NamespaceURI.Length != 0 || reader.GetAttribute("configSource") is not null)
                    return "Unsupported";
                if (state is not null)
                    return "Ambiguous";
                // Other attributes may carry sensitive values. Never inspect, resolve or emit them.
                state = reader.GetAttribute("enabled")?.Trim() switch
                {
                    string value when value.Equals("true", StringComparison.OrdinalIgnoreCase) => "DeclaredEnabled",
                    string value when value.Equals("false", StringComparison.OrdinalIgnoreCase) => "DeclaredDisabled",
                    null => "MissingEnabledFlag",
                    _ => "InvalidEnabledFlag"
                };
            }
            return state ?? "MissingDeclaration";
        }
        catch (XmlException)
        {
            return "Malformed";
        }
    }
}

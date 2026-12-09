using System.Globalization;

namespace EMI.Application.Analysis;

internal static class CanonicalWindowsSid
{
    private const int MaximumSidLength = 192;

    // This offline subset deliberately supports only canonical decimal authorities/subauthorities.
    internal static bool IsDecimal(string? sid)
    {
        if (sid is null || sid.Length is < 7 or > MaximumSidLength || !sid.StartsWith("S-1-", StringComparison.Ordinal))
            return false;
        var parts = sid.Split('-');
        if (parts.Length is < 4 or > 18 || !CanonicalDigits(parts[2], 15) ||
            !ulong.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out ulong authority) ||
            authority > 0xFFFFFFFFFFFF)
            return false;
        for (int i = 3; i < parts.Length; i++)
            if (!CanonicalDigits(parts[i], 10) ||
                !uint.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out _))
                return false;
        return true;
    }

    private static bool CanonicalDigits(string part, int maxLength) =>
        part.Length > 0 && part.Length <= maxLength && (part.Length == 1 || part[0] != '0') &&
        part.All(char.IsAsciiDigit);
}

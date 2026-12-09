using System.Globalization;
using EMI.Application.Analysis;

// Fixture transport only: typed synthetic UTC endpoints go in, one fixed-level predicate comes out.
const string Format = "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'";
const DateTimeStyles Styles = DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal;
if (args is not [var lower, var upper] ||
    !DateTimeOffset.TryParseExact(lower, Format, CultureInfo.InvariantCulture, Styles, out var start) ||
    !DateTimeOffset.TryParseExact(upper, Format, CultureInfo.InvariantCulture, Styles, out var end))
{
    Console.Error.WriteLine("Expected two exact UTC fixture endpoints.");
    return 2;
}

try
{
    Console.WriteLine(WindowsEventQueryFilter.Build(new(start, end),
        WindowsEventLevels.Error | WindowsEventLevels.Warning));
    return 0;
}
catch (ArgumentException)
{
    Console.Error.WriteLine("The fixture UTC interval is invalid.");
    return 2;
}

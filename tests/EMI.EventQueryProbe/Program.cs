using System.Globalization;
using EMI.Application.Analysis;

// Fixture transport only: typed synthetic UTC endpoints go in, one fixed-level predicate comes out.
const string Format = "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'";
const DateTimeStyles Styles = DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal;
if (args is ["--verify-record", ..])
    return VerifyRecord(args);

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

static int VerifyRecord(string[] arguments)
{
    if (arguments is not ["--verify-record", var record, var id, var level, var utc] ||
        !long.TryParse(record, NumberStyles.None, CultureInfo.InvariantCulture, out var recordId) || recordId <= 0 ||
        !ushort.TryParse(id, NumberStyles.None, CultureInfo.InvariantCulture, out var eventId) || eventId != 301 ||
        !byte.TryParse(level, NumberStyles.None, CultureInfo.InvariantCulture, out var eventLevel) || eventLevel != 3 ||
        !DateTimeOffset.TryParseExact(utc, Format, CultureInfo.InvariantCulture, Styles, out var created) ||
        created == default)
    {
        Console.Error.WriteLine("Expected scalar metadata from the synthetic warning record.");
        return 2;
    }

    var expected = new WindowsEventRecordFields(recordId, eventId, eventLevel, created);
    int attempts = 0;
    var evidence = WindowsEventRecordProjection.Project(expected, () =>
    {
        attempts++;
        throw new FormatException("Synthetic message format failure");
    });
    if (attempts != 1 || evidence.Fields != expected || evidence.Fields.Created.Offset != TimeSpan.Zero ||
        evidence.MessageStatus != EventMessageAvailability.Failed)
        return 1;
    Console.WriteLine("Projection preserved the structured synthetic event.");
    return 0;
}

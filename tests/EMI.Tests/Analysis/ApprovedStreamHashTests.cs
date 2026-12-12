using EMI.Application.Analysis;

internal static class ApprovedStreamHashTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var clock = new TestClock();
        var scope = new ApprovedFileIdentityScope(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), clock.Now.AddMinutes(-1), clock.Now.AddMinutes(1))
            { SuppliedHashByteLimit = 3 };
        var stamp = new SuppliedFileHashStamp(Guid.NewGuid(), 3, clock.Now);
        using var stream = new MemoryStream("abc"u8.ToArray());
        var input = new ApprovedStreamInput(scope.Scope, scope.Snapshot, scope.Root, scope.FirstEntry,
            stream, () => stamp);
        foreach (var invalid in new[] { scope with { SuppliedHashByteLimit = null },
            scope with { SuppliedHashByteLimit = 2 }, scope with { Root = Guid.NewGuid() },
            scope with { Snapshot = Guid.NewGuid() }, scope with { ExpiresAt = clock.Now } })
        {
            var rejected = await ApprovedStreamHash.ReadAsync(invalid, input, clock, default);
            check(rejected.Value is null && stream.Position == 0, "Invalid scope or size cannot consume bytes.");
        }

        var denied = await ApprovedStreamHash.ReadAsync(scope,
            input with { Observe = () => throw new UnauthorizedAccessException() }, clock, default);
        var absent = await ApprovedStreamHash.ReadAsync(scope,
            input with { Observe = () => throw new FileNotFoundException() }, clock, default);
        check(denied.Coverage == SuppliedFileMetadataCoverage.AccessDenied &&
            absent.Coverage == SuppliedFileMetadataCoverage.NotCollected, "Missing and denied evidence differ.");

        var valid = await ApprovedStreamHash.ReadAsync(scope, input, clock, default);
        check(valid.Value?.Sha256 == "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD" &&
            stream.CanRead, "Exact budget produces the known SHA-256 vector without disposing the source.");
        using var empty = new MemoryStream();
        var zero = await ApprovedStreamHash.ReadAsync(scope, input with
            { Content = empty, Observe = () => stamp with { SizeBytes = 0 } }, clock, default);
        check(zero.Value?.Sha256 == "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            "A stable empty stream differs from missing data.");

        stream.Position = 0;
        var changed = await ApprovedStreamHash.ReadAsync(scope, input with
        {
            Entry = scope.SecondEntry,
            Observe = () => stream.Position == 0 ? stamp : stamp with { Version = Guid.NewGuid() }
        }, clock, default);
        var collector = new ScopedFileIdentityCollector(scope, (_, _) =>
            ValueTask.FromResult(new SuppliedFileIdentityInputs { FirstHash = valid, SecondHash = changed }), clock);
        var report = await collector.CollectAsync(default);
        check(changed.Value is { Sha256: null } &&
            report.Observations.Any(x => x.Field == "hashCoverage" && x.Value is "ObservedChange") &&
            report.Observations.Any(x => x.Field == "hashComparison" && x.Value is "NotComparable"),
            "A same-length replacement cannot produce a digest comparison.");

        using var other = new MemoryStream("abc"u8.ToArray());
        var right = input with { Entry = scope.SecondEntry, Content = other };
        stream.Position = 0;
        var swapped = await ApprovedStreamHash.CreateCollector(scope, right, input, clock).CollectAsync(default);
        check(stream.Position == 0 && other.Position == 0 &&
            swapped.Observations.Count(x => x.Value is "ScopeMismatch") == 2,
            "Swapping entries cannot redirect a read.");
        var alias = await ApprovedStreamHash.CreateCollector(scope, input, right with { Content = stream }, clock)
            .CollectAsync(default);
        check(stream.Position == 0 && alias.Observations.Any(x => x.Value is "NotComparable"),
            "A shared cursor cannot serve as two independent observations.");
        var pair = ApprovedStreamHash.CreateCollector(scope, input, right, clock);
        var match = await pair.CollectAsync(default);
        check(match.Observations.Any(x => x.Value is "MatchingSuppliedDigests") &&
            match.Observations.All(x => !Equals(x.Value, valid.Value?.Sha256)),
            "A matched pair publishes the assessment without the digest.");
        stream.Position = other.Position = 0;
        var replay = await pair.CollectAsync(default);
        check(replay.Observations.Any(x => x.Value is "NotComparable") && stream.Position == 0 && other.Position == 0,
            "Rewinding cannot replay a consumed pair.");
        var failedLeft = input with { Observe = () => throw new UnauthorizedAccessException() };
        var isolated = await ApprovedStreamHash.CreateCollector(scope, failedLeft, right, clock).CollectAsync(default);
        check(isolated.Observations.Any(x => x.Value is "NotAccessible") &&
            isolated.Observations.Any(x => x.Value is "StableSuppliedDigest") &&
            isolated.Observations.Any(x => x.Value is "NotComparable"),
            "A denied first entry preserves the independently approved second assessment.");
        other.Position = 0;
        var disabled = await ApprovedStreamHash.CreateCollector(scope with { SuppliedHashByteLimit = null },
            input, right, clock).CollectAsync(default);
        check(stream.Position == 0 && other.Position == 0 &&
            disabled.Observations.All(x => !x.Field.StartsWith("hash", StringComparison.Ordinal)),
            "Pair integration never enables a disabled hash scope.");
        var moved = await ApprovedStreamHash.ReadAsync(scope, input with
        {
            Observe = () =>
            {
                if (stream.Position == stream.Length) stream.Position = 0;
                return stamp;
            }
        }, clock, default);
        check(moved.Value is null, "A final observer that repositions the stream invalidates the digest.");

        using var interrupted = new ShortStream();
        var truncated = await ApprovedStreamHash.ReadAsync(scope, input with { Content = interrupted }, clock, default);
        check(truncated.Value is null, "Early EOF cannot yield a prefix digest.");
        stream.Position = 0;
        var expired = await ApprovedStreamHash.ReadAsync(scope, input with
        {
            Observe = () =>
            {
                if (stream.Position > 0) clock.Now = scope.ExpiresAt;
                return stamp;
            }
        }, clock, default);
        check(expired.Value is null, "Expiry during final observation suppresses the digest.");
        bool cancelled = false;
        try { await ApprovedStreamHash.ReadAsync(scope, input, clock, new CancellationToken(true)); }
        catch (OperationCanceledException) { cancelled = true; }
        check(cancelled, "A cancelled request cannot be reported as missing.");
    }

    private sealed class TestClock : TimeProvider
    {
        internal DateTimeOffset Now { get; set; } = DateTimeOffset.UnixEpoch;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class ShortStream : MemoryStream
    {
        public ShortStream() : base(new byte[3]) { }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(0);
    }
}

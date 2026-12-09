using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using EMI.Application.Analysis;

[SupportedOSPlatform("windows")]
internal static class DisposableEventCursorCases
{
    internal static int Verify(string verb, Guid fixtureKey, EventUtcInterval interval, long expectedRecordId)
    {
        if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted" ||
            Environment.GetEnvironmentVariable("GITHUB_REPOSITORY") != "BlackWoodRiv/EnterpriseMachineInspector" ||
            Environment.GetEnvironmentVariable("GITHUB_REF") != "refs/heads/main" ||
            fixtureKey == Guid.Empty || expectedRecordId <= 0)
            return 2;

        // The PowerShell harness owns this GUID-derived synthetic channel and source.
        // Never accept a channel path from the caller or fall back to another channel.
        string suffix = fixtureKey.ToString("N");
        string channel = "E" + suffix[..7];
        string source = "EmiFixture" + suffix;
        const WindowsEventLevels levels = WindowsEventLevels.Error | WindowsEventLevels.Warning;
        int opens = 0;
        IWindowsEventRecordCursor Open(string predicate, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            opens++;
            return new FixtureCursor(channel, source, predicate);
        }

        if (verb == "--verify-native-denied")
        {
            var denied = BoundedWindowsEventRead.Read(interval, levels, 1, Open);
            if (opens != 1 || denied.Outcome != WindowsEventReadOutcome.AccessDenied || denied.Records.Count != 0)
                return 1;
            var deniedCoverage = EventRetentionWindow.FromBoundedRead("fixture-event-scope", interval, denied);
            if (deniedCoverage is not { QueryState: EventWindowQueryState.AccessDenied, Actual: null, EarliestRetainedUtc: null })
                return 1;
            Console.WriteLine("EMI_NATIVE_EVENT_CURSOR_DENIED");
            return 0;
        }

        int probes = 0;
        var result = BoundedWindowsEventRead.Read(interval, levels, 1, Open, _ =>
        {
            probes++;
            // Exercise the designed fallback without requesting or formatting event messages.
            throw new FormatException("Injected synthetic formatter failure.");
        });
        if (opens != 1 || probes != 1 || result.Outcome != WindowsEventReadOutcome.RecordLimitReached ||
            result.Records.Count != 1 || result.Records[0].Fields != new WindowsEventRecordFields(
                expectedRecordId, 301, 3, interval.StartUtc) || result.Records[0].Fields.Created.Offset != TimeSpan.Zero ||
            result.Records[0].MessageStatus != EventMessageAvailability.Failed)
            return 1;

        // The PowerShell harness provides the first exact timestamp from its independent full
        // inventory of this three-record fixture; the bounded cursor itself cannot infer the retained range.
        var coverage = EventRetentionWindow.FromBoundedRead("fixture-event-scope", interval, result, interval.StartUtc);
        var serialized = System.Text.Json.JsonSerializer.Serialize(coverage);
        if (coverage is not { QueryState: EventWindowQueryState.Partial, Actual: null,
                RetentionBoundary: EventRetentionBoundary.BeginsAtOrBeforeRequestedStart } ||
            coverage.EarliestRetainedUtc != interval.StartUtc || serialized.Contains(channel, StringComparison.Ordinal) ||
            serialized.Contains(source, StringComparison.Ordinal))
            return 1;

        using var preCancelled = new CancellationTokenSource();
        preCancelled.Cancel();
        if (!Cancelled(preCancelled.Token, null) || opens != 1)
            return 1;

        using var during = new CancellationTokenSource();
        bool observedNativeRecord = false;
        if (!Cancelled(during.Token, fields =>
            {
                observedNativeRecord = fields.RecordId == expectedRecordId;
                during.Cancel();
                return false;
            }) || !observedNativeRecord || opens != 2)
            return 1;

        Console.WriteLine("EMI_NATIVE_EVENT_CURSOR_PASSED");
        return 0;

        bool Cancelled(CancellationToken token, Func<WindowsEventRecordFields, bool>? probe)
        {
            try { _ = BoundedWindowsEventRead.Read(interval, levels, 1, Open, probe, token); }
            catch (OperationCanceledException ex) when (ex.CancellationToken == token) { return true; }
            return false;
        }
    }

    private sealed class FixtureCursor : IWindowsEventRecordCursor
    {
        private readonly EventLogReader reader;
        private readonly string channel;
        private readonly string source;

        internal FixtureCursor(string channel, string source, string predicate)
        {
            this.channel = channel;
            this.source = source;
            try
            {
                reader = new EventLogReader(new EventLogQuery(channel, PathType.LogName, predicate)) { BatchSize = 1 };
            }
            catch (EventLogException ex) { throw Classify(ex); }
        }

        public WindowsEventRecordFields? ReadNext(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var record = reader.ReadEvent(TimeSpan.FromSeconds(4));
                cancellationToken.ThrowIfCancellationRequested();
                if (record is null)
                    return null;
                if (!string.Equals(record.LogName, channel, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(record.ProviderName, source, StringComparison.Ordinal) ||
                    record.RecordId is not { } id || record.Level is not { } level || record.TimeCreated is not { } time)
                    throw new IOException("Unexpected metadata in the synthetic source.");
                return new(id, record.Id, level, new DateTimeOffset(time.ToUniversalTime()));
            }
            catch (EventLogException ex) { throw Classify(ex); }
        }

        private static Exception Classify(EventLogException ex) =>
            ex.HResult == unchecked((int)0x80070005)
                ? new UnauthorizedAccessException("Synthetic channel access was denied.")
                : new IOException("Synthetic event source unavailable.");

        public void Dispose() => reader.Dispose();
    }
}

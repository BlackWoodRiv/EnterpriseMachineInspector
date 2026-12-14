using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal static class ScopedLogSourceScan
{
    internal static ScopedApplicationLogSourceCollector Create(string root, string relativeFile,
        ApplicationLogSourceKind kind, TimeProvider clock)
    {
        var scope = Guid.NewGuid();
        var now = clock.GetUtcNow();
        var approval = new LogSourceApproval(scope, Guid.NewGuid(), kind, now, now.AddMinutes(2));
        var request = WindowsLogSourceMetadataProvider.CreateRequest(scope, root, relativeFile);
        var authorizer = new ScanOperationConsent(scope,
            [new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, approval.ExpiresAt)], clock);
        var provider = new WindowsLogSourceMetadataProvider(approval, root, relativeFile, authorizer, clock);
        return new ScopedApplicationLogSourceCollector(scope, [approval], provider.ReadAsync, clock);
    }
    internal static WindowsLogDirectoryCollector CreateDirectory(string root, ApplicationLogSourceKind kind,
        TimeProvider clock, LogConfigurationFormat? format = null)
    {
        var scope = Guid.NewGuid();
        var now = clock.GetUtcNow();
        var expires = now.AddMinutes(2);
        var request = WindowsLogDirectoryCollector.CreateRequest(scope, root);
        var authorizer = new ScanOperationConsent(scope,
            [new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, expires)], clock);
        return new WindowsLogDirectoryCollector(scope, root, kind, expires, authorizer, clock, format is { } selected
            ? (approvedRoot, eligible, result, token) =>
                CompareDirectoryInputAsync(approvedRoot, eligible, result, selected, () => Console.OpenStandardInput(), clock, token)
            : null);
    }

    internal static async Task<Collection> CompareDirectoryInputAsync(string root, IReadOnlyList<string> eligible,
        Collection result, LogConfigurationFormat format, Func<Stream> openInput, TimeProvider clock, CancellationToken scanToken)
    {
        scanToken.ThrowIfCancellationRequested();
        try
        {
            using var input = openInput();
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(scanToken);
            deadline.CancelAfter(TimeSpan.FromSeconds(5));
            return await CompareDirectoryAsync(root, eligible, result, format, input, clock, deadline.Token, scanToken);
        }
        catch (Exception ex) when (IsInputFailure(ex))
        {
            scanToken.ThrowIfCancellationRequested();
            return WithDirectoryComparison(result, InputFailure(ex), clock);
        }
    }

    private static bool IsInputFailure(Exception error) =>
        error is IOException or ObjectDisposedException or NotSupportedException or UnauthorizedAccessException;

    private static LogConfigurationEvidence InputFailure(Exception error) =>
        new(error is UnauthorizedAccessException ? "InputAccessDenied" : "InputUnavailable", 0, 0, 0, 0, 0, 0);

    internal static async Task<Collection> CompareDirectoryAsync(string root, IReadOnlyList<string> eligible,
        Collection result, LogConfigurationFormat format, Stream input, TimeProvider clock,
        CancellationToken inputToken, CancellationToken scanToken)
    {
        LogConfigurationEvidence evidence;
        try
        {
            evidence = await ReadBoundedAsync(input, bytes =>
                ApprovedLogConfigurationEvidence.AnalyzeDirectory(format, bytes, root, eligible), inputToken);
        }
        catch (OperationCanceledException) when (!scanToken.IsCancellationRequested)
        {
            evidence = new("InputTimedOut", 0, 0, 0, 0, 0, 0);
        }
        catch (Exception ex) when (IsInputFailure(ex))
        {
            evidence = InputFailure(ex);
        }
        scanToken.ThrowIfCancellationRequested();
        return WithDirectoryComparison(result, evidence, clock);
    }

    private static Collection WithDirectoryComparison(Collection result, LogConfigurationEvidence evidence, TimeProvider clock)
    {
        var rows = result.Observations.ToList();
        string coverage = evidence.Coverage != "Evaluated" ? evidence.Coverage :
            result.Status == RunStatus.Success ? "ComparedWithinObservedDirectory" : "ComparedWithinPartialDirectory";
        Add("directoryConfigurationCoverage", coverage);
        if (evidence.Coverage == "Evaluated")
        {
            Add("declaredSerilogFileSinkCount", evidence.SerilogFileSinks);
            Add("declaredSerilogAuditFileSinkCount", evidence.SerilogAuditFileSinks);
            Add("declaredNLogFileTargetCount", evidence.NLogFileTargets);
            Add("declaredNLogAsyncFileTargetCount", evidence.NLogAsyncFileTargets);
            Add("declaredLog4NetFileAppenderCount", evidence.Log4NetFileAppenders);
            Add("observedFileSinkLiteralMatchCount", evidence.ExactPathMatches);
            Add("observedSerilogFileSinkLiteralMatchCount", evidence.SerilogExactMatches);
            Add("observedSerilogAuditLiteralMatchCount", evidence.SerilogAuditExactMatches);
            Add("observedNLogFileTargetLiteralMatchCount", evidence.NLogExactMatches);
            Add("observedLog4netAppenderLiteralMatchCount", evidence.Log4NetExactMatches);
            Add("observedArchiveLiteralMatchCount", evidence.NLogArchiveExactMatches);
            Add("fileSinkRelativeNameHintCount", evidence.RelativePathHints);
            Add("archiveRelativeNameHintCount", evidence.NLogArchiveRelativeHints);
            Add("unobservedDirectFileSinkDeclarationCount", evidence.DirectUnobservedDeclarations);
            Add("unobservedDirectArchiveDeclarationCount", evidence.NLogArchiveDirectUnobservedDeclarations);
            Add("unmatchedFileSinkLiteralCount", evidence.UnmatchedLiteralDeclarations);
            Add("unmatchedArchiveLiteralCount", evidence.NLogArchiveUnmatchedDeclarations);
            Add("unresolvedFileSinkDeclarationCount", evidence.UnresolvedPathDeclarations);
            Add("unresolvedArchiveDeclarationCount", evidence.NLogArchiveUnresolvedDeclarations);
        }
        bool evaluated = evidence.Coverage == "Evaluated";
        string explanation = evaluated
            ? " Supplied literal paths compared with observed direct files only; matches count declarations, not running sinks."
            : " Optional configuration evidence could not be compared; accepted directory metadata is retained.";
        return new(result.Status == RunStatus.Success && !evaluated ? RunStatus.Partial : result.Status,
            result.Coverage + explanation, rows.AsReadOnly(), result.ErrorCode);

        void Add(string field, object value) => rows.Add(new("logs.approvedDirectoryConfiguration", field, value,
            "Bounded inert configuration compared with approved direct directory metadata",
            clock.GetUtcNow().ToUniversalTime(), Unit: value is int ? "count" : null,
            EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }

    internal static Task<LogConfigurationEvidence> ReadConfigurationAsync(string root, string relative,
        LogConfigurationFormat format, Stream input, CancellationToken token)
    {
        var request = WindowsLogSourceMetadataProvider.CreateRequest(Guid.NewGuid(), root, relative);
        return ReadBoundedAsync(input, bytes => ApprovedLogConfigurationEvidence.Analyze(format, bytes,
            request.Scope.ResourceId, relative), token);
    }

    private static async Task<LogConfigurationEvidence> ReadBoundedAsync(Stream input,
        Func<ReadOnlyMemory<byte>, LogConfigurationEvidence> analyze, CancellationToken token)
    {
        var buffer = new byte[ApprovedLogConfigurationEvidence.MaximumBytes + 1];
        try
        {
            int received = 0;
            while (received < buffer.Length)
            {
                int read = await input.ReadAsync(buffer.AsMemory(received), token);
                if (read == 0) break;
                received += read;
            }
            token.ThrowIfCancellationRequested();
            return analyze(buffer.AsMemory(0, received));
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(buffer); }
    }

    internal static EMI.Abstractions.ICollector WithConfiguration(ScopedApplicationLogSourceCollector inner,
        LogConfigurationEvidence evidence, TimeProvider clock) => new ConfigurationCollector(inner, evidence, clock);

    private sealed class ConfigurationCollector(ScopedApplicationLogSourceCollector inner,
        LogConfigurationEvidence evidence, TimeProvider clock) : EMI.Abstractions.ICollector
    {
        public CollectorDescriptor Descriptor => inner.Descriptor;

        public async Task<Collection> CollectAsync(CancellationToken token)
        {
            var result = await inner.CollectAsync(token);
            token.ThrowIfCancellationRequested();
            var rows = result.Observations.ToList();
            Add("configurationCoverage", evidence.Coverage);
            if (evidence.Coverage == "Evaluated")
            {
                Add("serilogFileSinkCount", evidence.SerilogFileSinks);
                Add("nlogFileTargetCount", evidence.NLogFileTargets);
                Add("nlogAsyncFileTargetCount", evidence.NLogAsyncFileTargets);
                Add("log4netFileAppenderCount", evidence.Log4NetFileAppenders);
                Add("exactApprovedPathMatchCount", evidence.ExactPathMatches);
                Add("relativePathHintCount", evidence.RelativePathHints);
                Add("rollingDeclarationCount", evidence.RollingDeclarations);
                Add("serilogExactMatchCount", evidence.SerilogExactMatches);
                Add("serilogAuditFileSinkCount", evidence.SerilogAuditFileSinks);
                Add("serilogAuditExactMatchCount", evidence.SerilogAuditExactMatches);
                Add("nlogExactMatchCount", evidence.NLogExactMatches);
                Add("log4netExactMatchCount", evidence.Log4NetExactMatches);
                Add("unresolvedPathDeclarationCount", evidence.UnresolvedPathDeclarations);
                Add("unmatchedLiteralDeclarationCount", evidence.UnmatchedLiteralDeclarations);
                Add("nlogArchiveExactMatchCount", evidence.NLogArchiveExactMatches);
                Add("nlogArchiveRelativeHintCount", evidence.NLogArchiveRelativeHints);
                Add("nlogArchiveUnresolvedCount", evidence.NLogArchiveUnresolvedDeclarations);
                Add("nlogArchiveUnmatchedCount", evidence.NLogArchiveUnmatchedDeclarations);
            }
            // This CLI wrapper is used only for the same explicitly selected exact resource.
            // A literal match plus a successful attributes probe does not establish a running sink.
            bool observed = result.Status == RunStatus.Success && result.Observations.Any(o => o is
                { Entity: "logs.approvedSources", Field: "approvedSourceCount", Value: 1 });
            AddComparison("fileSinkLiteralMetadataComparison", evidence.ExactPathMatches);
            AddComparison("archiveLiteralMetadataComparison", evidence.NLogArchiveExactMatches);
            var status = result.Status == RunStatus.Success && evidence.Coverage != "Evaluated" ? RunStatus.Partial : result.Status;
            return new(status, result.Coverage + " Supplied configuration declarations are separate from observed metadata.",
                rows.AsReadOnly(), result.ErrorCode);

            void AddComparison(string field, int matches)
            {
                string state = evidence.Coverage != "Evaluated" ? "ConfigurationNotEvaluated" :
                    matches == 0 ? "NoExactLiteralMatch" :
                    observed ? "LiteralMatchMetadataObserved" : "LiteralMatchMetadataNotObserved";
                rows.Add(new("logs.configurationComparison", field, state,
                    "Exact approved lexical declaration compared with scoped file metadata",
                    clock.GetUtcNow().ToUniversalTime(), EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            }

            void Add(string field, object value) => rows.Add(new("logs.suppliedConfiguration", field, value,
                "Bounded inert framework configuration", clock.GetUtcNow().ToUniversalTime(),
                Unit: value is int ? "count" : null, EvidenceType: "Configured", Classification: DataClassification.Restricted));
        }
    }
}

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
    internal static WindowsLogDirectoryCollector CreateDirectory(string root, ApplicationLogSourceKind kind, TimeProvider clock)
    {
        var scope = Guid.NewGuid();
        var now = clock.GetUtcNow();
        var expires = now.AddMinutes(2);
        var request = WindowsLogDirectoryCollector.CreateRequest(scope, root);
        var authorizer = new ScanOperationConsent(scope,
            [new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, expires)], clock);
        return new WindowsLogDirectoryCollector(scope, root, kind, expires, authorizer, clock);
    }
    internal static async Task<LogConfigurationEvidence> ReadConfigurationAsync(string root, string relative,
        LogConfigurationFormat format, Stream input, CancellationToken token)
    {
        var request = WindowsLogSourceMetadataProvider.CreateRequest(Guid.NewGuid(), root, relative);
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
            return ApprovedLogConfigurationEvidence.Analyze(format, buffer.AsMemory(0, received),
                request.Scope.ResourceId, relative);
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

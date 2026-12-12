namespace EMI.Reporting;

// Guidance is keyed only to fixed catalog IDs; source text and observed values are never used.
internal static class ProjectFindingRecommendations
{
    internal const string Unknown = "Compare this declaration with effective deployment settings before changing it.";

    internal static string? Profile(string id) => id switch
    {
        "VJ01" or "VJ02" or "VJ03" or "VJ04" or "VJ05" or "VJ06" or "VJ07" or "VJ08" or "VJ09" or "VJ10" or "VJ11" or "VJ12" or "VJ13" or "VJ14" or "VJ15" or "VJ16" =>
            "Review the Kestrel protocol, request limit or timeout against the deployed ASP.NET Core version and load-test the approved configuration.",
        "VJ17" or "VJ18" or "VJ19" or "VJ20" or "VJ21" or "VJ22" or "VJ23" or "VJ24" or "VJ25" or "VJ26" or "VJ27" or "VJ28" or "VJ29" or "VJ30" or "VJ31" or "VJ32" =>
            "Review the logging provider's supported options and retention and redaction policy; verify diagnostics with synthetic events.",
        "VJ33" or "VJ34" or "VJ35" or "VJ36" or "VJ37" or "VJ38" or "VJ39" or "VJ40" or "VJ41" or "VJ42" or "VJ43" or "VJ44" =>
            "Verify the host lifecycle or path setting against the deployed application's hosting model and startup/shutdown tests.",
        "VJ45" or "VJ46" or "VJ47" or "VJ48" or "VJ49" or "VJ50" or "VJ51" or "VJ52" or "VJ53" or "VJ54" or "VJ55" or "VJ56" or "VJ57" or "VJ58" or "VJ59" or "VJ60" =>
            "Review resource limits, expiration and throughput settings against the application workload; validate with representative load tests.",
        "VJ61" or "VJ62" or "VJ63" or "VJ64" or "VJ65" or "VJ66" or "VJ67" or "VJ68" or "VJ69" or "VJ70" =>
            "Verify retry, timeout and circuit-breaker policy against dependency behavior; test transient failures and avoid retry amplification.",
        "VJ71" or "VJ72" or "VJ73" or "VJ74" or "VJ75" or "VJ76" or "VJ77" or "VJ78" or "VJ79" or "VJ80" =>
            "Verify the database provider's supported configuration and timeout or pooling policy in a disposable environment; keep diagnostic data restricted.",
        "VX01" or "VX02" or "VX03" or "VX04" or "VX05" or "VX06" or "VX07" or "VX08" or "VX09" or "VX10" or "VX11" or "VX12" or "VX13" or "VX14" or "VX15" or "VX16" or "VX17" or "VX18" or "VX19" or "VX20" =>
            "Verify the ASP.NET runtime option and units against the deployed framework version; test the affected request or compilation behavior.",
        "VX21" or "VX22" or "VX23" or "VX24" or "VX25" or "VX26" or "VX27" or "VX28" or "VX29" or "VX30" or "VX31" or "VX32" or "VX33" or "VX34" or "VX35" =>
            "Verify session, authentication and cookie settings against the application policy and test authorized and unauthorized requests in a disposable environment.",
        "VX36" or "VX37" or "VX38" or "VX39" or "VX40" or "VX41" or "VX42" or "VX43" or "VX44" or "VX45" or "VX46" or "VX47" or "VX48" or "VX49" or "VX50" or "VX51" or "VX52" or "VX53" or "VX54" or "VX55" or "VX56" or "VX57" or "VX58" or "VX59" or "VX60" =>
            "Verify the IIS or ASP.NET Core hosting option against the installed feature and configuration schema; test the affected site in an approved environment.",
        "VP01" or "VP02" or "VP03" or "VP04" or "VP05" or "VP06" or "VP07" or "VP08" or "VP09" or "VP10" or "VP11" or "VP12" or "VP13" or "VP14" or "VP15" or "VP16" or "VP17" or "VP18" or "VP19" or "VP20" or "VP21" or "VP22" or "VP23" or "VP24" or "VP25" or "VP26" or "VP27" or "VP28" or "VP29" or "VP30" =>
            "Review the MSBuild property against the target SDK and configuration; validate a clean build without evaluating untrusted imports.",
        "VP31" or "VP32" or "VP33" or "VP34" or "VP35" or "VP36" or "VP37" or "VP38" or "VP39" or "VP40" or "VP41" or "VP42" or "VP43" or "VP44" or "VP45" or "VP46" or "VP47" or "VP48" or "VP49" or "VP50" or "VT11" or "VT12" or "VT13" or "VT14" or "VT15" or "VT16" or "VT17" or "VT18" or "VT19" or "VT20" =>
            "Verify the publish or deployment profile against the approved target and validate a disposable deployment before changing production.",
        "VP51" or "VP52" or "VP53" or "VP54" or "VP55" or "VP56" or "VP57" or "VP58" or "VP59" or "VP60" =>
            "Verify the package-management property against the SDK and restore policy; test a clean restore with approved sources.",
        "VT01" or "VT02" or "VT03" or "VT04" or "VT05" or "VT06" or "VT07" or "VT08" or "VT09" or "VT10" =>
            "Verify the application's diagnostic schema, severity and retention policy; test with synthetic messages and keep output restricted.",
        "VT21" or "VT22" or "VT23" or "VT24" or "VT25" or "VT26" or "VT27" or "VT28" or "VT29" or "VT30" or "VT31" or "VT32" or "VT33" or "VT34" or "VT35" or "VT36" or "VT37" or "VT38" or "VT39" or "VT40" =>
            "Verify the application's supported resource setting and units against capacity policy; test under a representative workload.",
        _ => null
    };

    internal static string Inference(string id) => id switch
    {
        "J01" or "J02" or "J03" or "J04" or "J05" =>
            "Review production log levels and exclude sensitive fields.",
        "J06" =>
            "Verify that the console formatter matches the log consumer and test structured output with synthetic events.",
        "J07" =>
            "Review whether the server-identification header is needed and validate the approved response-header policy.",
        "J08" =>
            "Prefer asynchronous request I/O where supported; verify compatibility and load-test before changing this setting.",
        "J09" or "X08" or "X09" =>
            "Review the declared request-body limit against legitimate upload requirements and resource budgets.",
        "J10" =>
            "Review the request-header budget against the application's protocol and proxy requirements.",
        "J11" =>
            "Validate the connection limit with representative concurrency and capacity testing.",
        "J12" or "X03" or "X04" =>
            "Return generic errors remotely and keep diagnostics in restricted logs.",
        "J13" =>
            "Restrict access to production API documentation.",
        "J14" =>
            "Specify the host names accepted by the deployment.",
        "J15" =>
            "Review health endpoint authorization and ensure responses disclose only necessary status.",
        "J16" =>
            "Review metrics endpoint authorization, cardinality and retention policy.",
        "J17" =>
            "Verify telemetry destinations, sampling and redaction policy with synthetic telemetry.",
        "J18" =>
            "Review ownership, defaults and rollout policy for declared feature flags.",
        "J19" or "J20" or "X15" or "T13" =>
            "Verify storage manually. A label alone cannot prove plaintext. Use a managed secret store for credentials.",
        "J21" or "J22" or "X16" or "X17" or "X18" or "T16" or "T17" or "T18" =>
            "Review outdated comments separately from deployed settings.",
        "J23" or "J24" =>
            "Correct the document and rerun analysis before assessing the setting.",
        "X01" =>
            "Disable compilation debugging for production releases.",
        "X02" =>
            "Verify that the target framework is supported by the deployed runtime and release policy.",
        "X05" =>
            "Check that an alternative access audit is enabled.",
        "X06" =>
            "Disable directory browsing unless explicitly required.",
        "X07" =>
            "Verify the declared TLS policy against the approved site's effective configuration and certificate lifecycle.",
        "X10" =>
            "Review request normalization policy and test expected application routes before changing IIS filtering.",
        "X11" =>
            "Limit stdout diagnostics to troubleshooting and restrict log access.",
        "X12" =>
            "Verify the hosting model against the installed hosting bundle and deployment architecture.",
        "X13" =>
            "Disable production tracing or restrict it to local administrators.",
        "X14" =>
            "Review whether anonymous access is intended and verify the application's authorization policy.",
        "T01" or "T02" =>
            "Confirm the W3C format and declared field schema before interpreting the log.",
        "T03" =>
            "Confirm the HTTP log format and use authorized aggregate diagnostics rather than inferring exposure from one line.",
        "T04" =>
            "Verify timestamp format and time zone before correlating events.",
        "T05" =>
            "Verify the logger's severity mapping and correlate with authorized diagnostic evidence.",
        "T06" or "T07" =>
            "Review the exception category in restricted diagnostics and reproduce with a sanitized test case.",
        "T08" or "T09" =>
            "Verify the file dialect and effective assignment rules before interpreting a structural match.",
        "T10" or "T11" =>
            "Confirm the delimiter and header schema before importing diagnostic data.",
        "T12" =>
            "Correlate the status-line structure with the authorized request context; it alone does not establish a fault.",
        "T14" =>
            "Verify the declared storage policy with the responsible administrator; the declaration is not proof of implementation.",
        "T15" =>
            "Treat the shape as unverified and review the approved credential-storage policy without exposing the underlying value.",
        _ => Unknown
    };
}

# Configuration value checks

These checks compare explicit literals with the EMI review profile. They describe the file only. Application-specific options may use different contracts. Missing settings, external references, conditional MSBuild properties and unresolved expressions are outside this profile. XML paths start under configuration. Build properties are direct children of an unconditional PropertyGroup. Text paths are individual assignment names.

Every row has generated negative, positive, boundary, absent-key and unresolved-reference fixtures in the portable suite. Checks do not emit source values.

## JSON · Kestrel

| ID | Setting | Expected literal |
|---|---|---|
| VJ01 | `Kestrel/Limits/MaxRequestLineSize` | integer ≥ 1 |
| VJ02 | `Kestrel/Limits/MaxRequestHeaderCount` | integer ≥ 1 |
| VJ03 | `Kestrel/Limits/MaxRequestBufferSize` | integer ≥ 1 |
| VJ04 | `Kestrel/Limits/MaxResponseBufferSize` | integer ≥ 0 |
| VJ05 | `Kestrel/Limits/MaxConcurrentUpgradedConnections` | integer ≥ 1 |
| VJ06 | `Kestrel/Limits/KeepAliveTimeout` | positive duration |
| VJ07 | `Kestrel/Limits/RequestHeadersTimeout` | positive duration |
| VJ08 | `Kestrel/Limits/Http2/MaxStreamsPerConnection` | integer ≥ 1 |
| VJ09 | `Kestrel/Limits/Http2/HeaderTableSize` | integer ≥ 0 |
| VJ10 | `Kestrel/Limits/Http2/MaxFrameSize` | integer 16384 through 16777215 |
| VJ11 | `Kestrel/Limits/Http2/MaxRequestHeaderFieldSize` | integer ≥ 1 |
| VJ12 | `Kestrel/Limits/Http2/InitialConnectionWindowSize` | integer 65535 through 2147483647 |
| VJ13 | `Kestrel/Limits/Http2/InitialStreamWindowSize` | integer 65535 through 2147483647 |
| VJ14 | `Kestrel/Limits/Http2/KeepAlivePingTimeout` | positive duration |
| VJ15 | `Kestrel/Limits/Http3/MaxRequestHeaderFieldSize` | integer ≥ 1 |
| VJ16 | `Kestrel/EndpointDefaults/Protocols` | one of Http1, Http2, Http3, Http1AndHttp2, Http1AndHttp2AndHttp3 |
## JSON · Logging

| ID | Setting | Expected literal |
|---|---|---|
| VJ17 | `Logging/Console/MaxQueueLength` | integer ≥ 1 |
| VJ18 | `Logging/Console/QueueFullMode` | one of Wait, DropWrite |
| VJ19 | `Logging/Console/FormatterOptions/SingleLine` | true or false |
| VJ20 | `Logging/Console/FormatterOptions/IncludeScopes` | true or false |
| VJ21 | `Logging/Console/FormatterOptions/UseUtcTimestamp` | true or false |
| VJ22 | `Logging/Console/FormatterOptions/ColorBehavior` | one of Default, Enabled, Disabled |
| VJ23 | `Logging/Console/FormatterOptions/JsonWriterOptions/Indented` | true or false |
| VJ24 | `Logging/Console/LogToStandardErrorThreshold` | one of Trace, Debug, Information, Warning, Error, Critical, None |
| VJ25 | `Logging/Debug/LogLevel/Default` | one of Trace, Debug, Information, Warning, Error, Critical, None |
| VJ26 | `Logging/EventLog/LogLevel/Default` | one of Trace, Debug, Information, Warning, Error, Critical, None |
| VJ27 | `Logging/EventSource/LogLevel/Default` | one of Trace, Debug, Information, Warning, Error, Critical, None |
| VJ28 | `Logging/Console/LogLevel/Default` | one of Trace, Debug, Information, Warning, Error, Critical, None |
| VJ29 | `Logging/LogLevel/Default` | one of Trace, Debug, Information, Warning, Error, Critical, None |
| VJ30 | `Logging/LogLevel/Microsoft` | one of Trace, Debug, Information, Warning, Error, Critical, None |
| VJ31 | `Logging/LogLevel/Microsoft.AspNetCore` | one of Trace, Debug, Information, Warning, Error, Critical, None |
| VJ32 | `Serilog/MinimumLevel/Default` | one of Verbose, Debug, Information, Warning, Error, Fatal |
## JSON · Hosting

| ID | Setting | Expected literal |
|---|---|---|
| VJ33 | `HostOptions/ShutdownTimeout` | positive duration |
| VJ34 | `HostOptions/StartupTimeout` | positive duration |
| VJ35 | `HostOptions/ServicesStartConcurrently` | true or false |
| VJ36 | `HostOptions/ServicesStopConcurrently` | true or false |
| VJ37 | `HostOptions/BackgroundServiceExceptionBehavior` | one of StopHost, Ignore |
| VJ38 | `CaptureStartupErrors` | true or false |
| VJ39 | `AllowedHosts` | nonempty text |
| VJ40 | `Environment` | nonempty text |
| VJ41 | `ApplicationName` | nonempty text |
| VJ42 | `ContentRoot` | nonempty text |
| VJ43 | `WebRoot` | nonempty text |
| VJ44 | `PreventHostingStartup` | true or false |
## JSON · Performance

| ID | Setting | Expected literal |
|---|---|---|
| VJ45 | `Cache/DefaultExpirationMinutes` | integer ≥ 1 |
| VJ46 | `Cache/SlidingExpirationMinutes` | integer ≥ 1 |
| VJ47 | `Cache/SizeLimit` | integer ≥ 1 |
| VJ48 | `Cache/CompactionPercentage` | decimal between 0 and 1 inclusive |
| VJ49 | `Cache/ExpirationScanFrequency` | positive duration |
| VJ50 | `ResponseCaching/MaximumBodySize` | integer ≥ 0 |
| VJ51 | `ResponseCaching/SizeLimit` | integer ≥ 1 |
| VJ52 | `OutputCache/SizeLimit` | integer ≥ 1 |
| VJ53 | `OutputCache/DefaultExpirationTimeSpan` | positive duration |
| VJ54 | `OutputCache/MaximumBodySize` | integer ≥ 0 |
| VJ55 | `RateLimiting/PermitLimit` | integer ≥ 1 |
| VJ56 | `RateLimiting/QueueLimit` | integer ≥ 0 |
| VJ57 | `RateLimiting/Window` | positive duration |
| VJ58 | `RateLimiting/SegmentsPerWindow` | integer ≥ 1 |
| VJ59 | `RateLimiting/TokensPerPeriod` | integer ≥ 1 |
| VJ60 | `RateLimiting/TokenLimit` | integer ≥ 1 |
## JSON · Resilience

| ID | Setting | Expected literal |
|---|---|---|
| VJ61 | `Retry/MaxRetryAttempts` | integer 1 through 1000 |
| VJ62 | `Retry/Delay` | positive duration |
| VJ63 | `Retry/UseJitter` | true or false |
| VJ64 | `Retry/BackoffType` | one of Constant, Linear, Exponential |
| VJ65 | `CircuitBreaker/FailureRatio` | decimal between 0 and 1 inclusive |
| VJ66 | `CircuitBreaker/MinimumThroughput` | integer ≥ 2 |
| VJ67 | `CircuitBreaker/SamplingDuration` | positive duration |
| VJ68 | `CircuitBreaker/BreakDuration` | positive duration |
| VJ69 | `HttpClient/Timeout` | positive duration |
| VJ70 | `HttpClient/MaxConnectionsPerServer` | integer ≥ 1 |
## JSON · Database

| ID | Setting | Expected literal |
|---|---|---|
| VJ71 | `Database/CommandTimeout` | integer ≥ 0 |
| VJ72 | `Database/ConnectionTimeout` | integer ≥ 0 |
| VJ73 | `Database/MaxRetryCount` | integer ≥ 0 |
| VJ74 | `Database/MaxRetryDelay` | positive duration |
| VJ75 | `Database/MaxPoolSize` | integer ≥ 1 |
| VJ76 | `Database/MinPoolSize` | integer ≥ 0 |
| VJ77 | `Database/BatchSize` | integer ≥ 1 |
| VJ78 | `Database/EnableDetailedErrors` | true or false |
| VJ79 | `Database/EnableSensitiveDataLogging` | true or false |
| VJ80 | `Database/Pooling` | true or false |
## XML · Runtime

| ID | Setting | Expected literal |
|---|---|---|
| VX01 | `system.web/httpRuntime@executionTimeout` | integer ≥ 1 |
| VX02 | `system.web/httpRuntime@maxUrlLength` | integer ≥ 0 |
| VX03 | `system.web/httpRuntime@maxQueryStringLength` | integer ≥ 0 |
| VX04 | `system.web/httpRuntime@requestLengthDiskThreshold` | integer ≥ 0 |
| VX05 | `system.web/httpRuntime@minFreeThreads` | integer ≥ 0 |
| VX06 | `system.web/httpRuntime@minLocalRequestFreeThreads` | integer ≥ 0 |
| VX07 | `system.web/httpRuntime@appRequestQueueLimit` | integer ≥ 1 |
| VX08 | `system.web/httpRuntime@enableVersionHeader` | true or false |
| VX09 | `system.web/httpRuntime@enableKernelOutputCache` | true or false |
| VX10 | `system.web/httpRuntime@useFullyQualifiedRedirectUrl` | true or false |
| VX11 | `system.web/compilation@batch` | true or false |
| VX12 | `system.web/compilation@batchTimeout` | integer ≥ 0 |
| VX13 | `system.web/compilation@maxBatchSize` | integer ≥ 1 |
| VX14 | `system.web/compilation@maxBatchGeneratedFileSize` | integer ≥ 1 |
| VX15 | `system.web/compilation@numRecompilesBeforeAppRestart` | integer ≥ 1 |
| VX16 | `system.web/compilation@optimizeCompilations` | true or false |
| VX17 | `system.web/compilation@strict` | true or false |
| VX18 | `system.web/compilation@explicit` | true or false |
| VX19 | `system.web/compilation@debug` | true or false |
| VX20 | `system.web/compilation@targetFramework` | nonempty text |
## XML · Session

| ID | Setting | Expected literal |
|---|---|---|
| VX21 | `system.web/sessionState@timeout` | integer ≥ 1 |
| VX22 | `system.web/sessionState@mode` | one of Off, InProc, StateServer, SQLServer, Custom |
| VX23 | `system.web/sessionState@cookieName` | nonempty text |
| VX24 | `system.web/sessionState@regenerateExpiredSessionId` | true or false |
| VX25 | `system.web/sessionState@useHostingIdentity` | true or false |
| VX26 | `system.web/sessionState@stateNetworkTimeout` | integer ≥ 1 |
| VX27 | `system.web/authentication@mode` | one of None, Windows, Passport, Forms |
| VX28 | `system.web/authentication/forms@timeout` | integer ≥ 1 |
| VX29 | `system.web/authentication/forms@slidingExpiration` | true or false |
| VX30 | `system.web/authentication/forms@requireSSL` | true or false |
| VX31 | `system.web/httpCookies@httpOnlyCookies` | true or false |
| VX32 | `system.web/httpCookies@requireSSL` | true or false |
| VX33 | `system.web/httpCookies@sameSite` | one of None, Lax, Strict, Unspecified |
| VX34 | `system.web/customErrors@mode` | one of On, Off, RemoteOnly |
| VX35 | `system.web/customErrors@redirectMode` | one of ResponseRedirect, ResponseRewrite |
## XML · IIS

| ID | Setting | Expected literal |
|---|---|---|
| VX36 | `system.webServer/aspNetCore@processPath` | nonempty text |
| VX37 | `system.webServer/aspNetCore@hostingModel` | one of InProcess, OutOfProcess |
| VX38 | `system.webServer/aspNetCore@startupTimeLimit` | integer 0 through 3600 |
| VX39 | `system.webServer/aspNetCore@shutdownTimeLimit` | integer 0 through 600 |
| VX40 | `system.webServer/aspNetCore@rapidFailsPerMinute` | integer ≥ 0 |
| VX41 | `system.webServer/aspNetCore@processesPerApplication` | integer 1 through 100 |
| VX42 | `system.webServer/aspNetCore@requestTimeout` | positive duration |
| VX43 | `system.webServer/aspNetCore@stdoutLogEnabled` | true or false |
| VX44 | `system.webServer/aspNetCore@disableStartUpErrorPage` | true or false |
| VX45 | `system.webServer/httpErrors@errorMode` | one of Custom, Detailed, DetailedLocalOnly |
| VX46 | `system.webServer/httpErrors@existingResponse` | one of Auto, Replace, PassThrough |
| VX47 | `system.webServer/httpProtocol@allowKeepAlive` | true or false |
| VX48 | `system.webServer/defaultDocument@enabled` | true or false |
| VX49 | `system.webServer/urlCompression@doStaticCompression` | true or false |
| VX50 | `system.webServer/urlCompression@doDynamicCompression` | true or false |
| VX51 | `system.webServer/caching@enabled` | true or false |
| VX52 | `system.webServer/caching@enableKernelCache` | true or false |
| VX53 | `system.webServer/caching@maxCacheSize` | integer ≥ 0 |
| VX54 | `system.webServer/caching@maxResponseSize` | integer ≥ 0 |
| VX55 | `system.webServer/security/requestFiltering/requestLimits@maxUrl` | integer ≥ 0 |
| VX56 | `system.webServer/security/requestFiltering/requestLimits@maxQueryString` | integer ≥ 0 |
| VX57 | `system.web/trace@requestLimit` | integer 0 through 10000 |
| VX58 | `system.web/trace@traceMode` | one of SortByTime, SortByCategory |
| VX59 | `system.web/trace@localOnly` | true or false |
| VX60 | `system.web/trace@pageOutput` | true or false |
## MSBuild · Build

| ID | Setting | Expected literal |
|---|---|---|
| VP01 | `TargetFramework` | nonempty text |
| VP02 | `TargetFrameworks` | nonempty text |
| VP03 | `RuntimeIdentifier` | nonempty text |
| VP04 | `RuntimeIdentifiers` | nonempty text |
| VP05 | `AssemblyName` | nonempty text |
| VP06 | `RootNamespace` | nonempty text |
| VP07 | `OutputType` | one of Exe, WinExe, Library, Module, AppContainerExe, WinMDObj |
| VP08 | `Nullable` | one of enable, disable, warnings, annotations |
| VP09 | `ImplicitUsings` | one of enable, disable, true, false |
| VP10 | `LangVersion` | nonempty text |
| VP11 | `TreatWarningsAsErrors` | true or false |
| VP12 | `WarningLevel` | integer ≥ 0 |
| VP13 | `Deterministic` | true or false |
| VP14 | `Optimize` | true or false |
| VP15 | `DebugSymbols` | true or false |
| VP16 | `DebugType` | one of none, full, pdbonly, portable, embedded |
| VP17 | `GenerateDocumentationFile` | true or false |
| VP18 | `GenerateAssemblyInfo` | true or false |
| VP19 | `GenerateTargetFrameworkAttribute` | true or false |
| VP20 | `AllowUnsafeBlocks` | true or false |
| VP21 | `CheckForOverflowUnderflow` | true or false |
| VP22 | `EnableDefaultItems` | true or false |
| VP23 | `EnableDefaultCompileItems` | true or false |
| VP24 | `EnableDefaultEmbeddedResourceItems` | true or false |
| VP25 | `EnableDefaultNoneItems` | true or false |
| VP26 | `EnableNETAnalyzers` | true or false |
| VP27 | `EnforceCodeStyleInBuild` | true or false |
| VP28 | `RunAnalyzersDuringBuild` | true or false |
| VP29 | `RunAnalyzersDuringLiveAnalysis` | true or false |
| VP30 | `ContinuousIntegrationBuild` | true or false |
## MSBuild · Deployment

| ID | Setting | Expected literal |
|---|---|---|
| VP31 | `PublishSingleFile` | true or false |
| VP32 | `PublishTrimmed` | true or false |
| VP33 | `PublishReadyToRun` | true or false |
| VP34 | `PublishAot` | true or false |
| VP35 | `SelfContained` | true or false |
| VP36 | `PublishSelfContained` | true or false |
| VP37 | `UseAppHost` | true or false |
| VP38 | `IncludeNativeLibrariesForSelfExtract` | true or false |
| VP39 | `IncludeAllContentForSelfExtract` | true or false |
| VP40 | `EnableCompressionInSingleFile` | true or false |
| VP41 | `InvariantGlobalization` | true or false |
| VP42 | `ServerGarbageCollection` | true or false |
| VP43 | `ConcurrentGarbageCollection` | true or false |
| VP44 | `TieredCompilation` | true or false |
| VP45 | `TieredPGO` | true or false |
| VP46 | `GenerateRuntimeConfigurationFiles` | true or false |
| VP47 | `GenerateDependencyFile` | true or false |
| VP48 | `CopyLocalLockFileAssemblies` | true or false |
| VP49 | `UseWPF` | true or false |
| VP50 | `UseWindowsForms` | true or false |
## MSBuild · Packages

| ID | Setting | Expected literal |
|---|---|---|
| VP51 | `IsPackable` | true or false |
| VP52 | `IsTestProject` | true or false |
| VP53 | `GeneratePackageOnBuild` | true or false |
| VP54 | `PackageId` | nonempty text |
| VP55 | `Version` | nonempty text |
| VP56 | `PackageVersion` | nonempty text |
| VP57 | `ManagePackageVersionsCentrally` | true or false |
| VP58 | `CentralPackageTransitivePinningEnabled` | true or false |
| VP59 | `RestorePackagesWithLockFile` | true or false |
| VP60 | `RestoreLockedMode` | true or false |
## Text · Diagnostics

| ID | Setting | Expected literal |
|---|---|---|
| VT01 | `LogLevel` | one of Trace, Debug, Information, Warning, Error, Critical, None |
| VT02 | `MinimumLevel` | one of Verbose, Trace, Debug, Info, Information, Warn, Warning, Error, Fatal, Critical, None, Off |
| VT03 | `LogToConsole` | true or false |
| VT04 | `LogToFile` | true or false |
| VT05 | `LogRetentionDays` | integer ≥ 1 |
| VT06 | `MaxLogFileSizeMB` | integer ≥ 1 |
| VT07 | `MaxLogFiles` | integer ≥ 1 |
| VT08 | `LogFormat` | nonempty text |
| VT09 | `EnableTracing` | true or false |
| VT10 | `EnableMetrics` | true or false |
## Text · Deployment

| ID | Setting | Expected literal |
|---|---|---|
| VT11 | `ASPNETCORE_ENVIRONMENT` | nonempty text |
| VT12 | `DOTNET_ENVIRONMENT` | nonempty text |
| VT13 | `ASPNETCORE_DETAILEDERRORS` | true or false |
| VT14 | `ASPNETCORE_PREVENTHOSTINGSTARTUP` | true or false |
| VT15 | `DOTNET_SYSTEM_GLOBALIZATION_INVARIANT` | one of 0, 1, true, false |
| VT16 | `DOTNET_RUNNING_IN_CONTAINER` | one of 0, 1, true, false |
| VT17 | `DOTNET_PROCESSOR_COUNT` | integer ≥ 1 |
| VT18 | `DOTNET_EnableDiagnostics` | one of 0, 1 |
| VT19 | `DOTNET_gcServer` | one of 0, 1 |
| VT20 | `DOTNET_TieredCompilation` | one of 0, 1 |
## Text · Resources

| ID | Setting | Expected literal |
|---|---|---|
| VT21 | `MaxWorkers` | integer ≥ 1 |
| VT22 | `WorkerCount` | integer ≥ 1 |
| VT23 | `QueueCapacity` | integer ≥ 1 |
| VT24 | `BatchSize` | integer ≥ 1 |
| VT25 | `PageSize` | integer ≥ 1 |
| VT26 | `MaxConcurrentRequests` | integer ≥ 1 |
| VT27 | `MaxConnections` | integer ≥ 1 |
| VT28 | `MaxRetries` | integer ≥ 0 |
| VT29 | `RetryDelayMs` | integer ≥ 0 |
| VT30 | `TimeoutSeconds` | integer ≥ 1 |
| VT31 | `ConnectTimeoutSeconds` | integer ≥ 1 |
| VT32 | `ReadTimeoutSeconds` | integer ≥ 1 |
| VT33 | `WriteTimeoutSeconds` | integer ≥ 1 |
| VT34 | `CacheTTLSeconds` | integer ≥ 0 |
| VT35 | `MaxPoolSize` | integer ≥ 1 |
| VT36 | `MinPoolSize` | integer ≥ 0 |
| VT37 | `CommandTimeoutSeconds` | integer ≥ 0 |
| VT38 | `BufferSize` | integer ≥ 1 |
| VT39 | `Port` | integer 1 through 65535 |
| VT40 | `MaxRequestSizeBytes` | integer ≥ 0 |

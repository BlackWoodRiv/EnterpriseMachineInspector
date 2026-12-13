# Configuration inference and validation

The 300-entry catalog contains 60 inference rules below and [240 literal value checks](config-value-rules.md). A file is assessed against its own format. There are 104 JSON checks, 78 configuration XML checks, 60 MSBuild checks and 58 text checks. A profile mismatch asks for review against the application contract. It does not establish a vulnerability.

Use a **single explicitly selected** JSON, XML, or text file. On Windows, pipe it into `emi inspect-config --format json|xml|text --output EXISTING_LOCAL_DIRECTORY` to produce the offline HTML and JSON bundle. Omit `--output` for JSON on stdout or use `emi inspect-config --list-rules` to list the catalog. For example, `Get-Content -Raw -Encoding utf8 -LiteralPath .\selected.txt | emi inspect-config --format text --output .`. The usual IIS report also uses the applicable rules for the two separately approved configuration files when content inspection is explicitly enabled.

The HTML groups matching signals by category and distinguishes declared, ambiguous, inferred, and unverified evidence. These matches do not establish active settings, actual exposure, storage security, or compliance; no match is not a safety verdict. An apparent hash envelope is not proof of hashing, a sensitive-looking key is not proof of a plaintext value, and a storage-mode declaration is unverified. No raw text, secret values, hashes, addresses, or connection strings are exported. External XML files are never resolved. Standalone and IIS checks accept 32 KiB. The [explicit-file CLI](data-volume-metadata-inventory.md) applies the applicable rules to selected files up to 100 KiB each. Full Scan project discovery does not read candidate file contents. Text checks accept up to 2,048 lines.

## Evidence interpretation

- JSON enabled flags recognize boolean true and the trimmed string "true" regardless of case. The latter carries a conversion caveat. Numbers and unrelated strings do not imply activation.
- Repeated JSON parents only raise ambiguity for relevant settings. A duplicated parent with no matching children produces no finding.
- A single XML element match records the element name's one-based line and column. Multiple declarations have no single location.
- Ambiguous declarations and external references receive review priority. Verify the effective configuration before acting. A rule's normal severity is not evidence that it is enabled.
- T14 accepts whitespace around the equals sign. All storage declarations remain unverified.

JSON comment rules accept standalone quoted key and value pairs on comment lines, including a trailing comma or leading block-comment star. They report the first comment opening per rule. Markers in quoted strings are ignored. J24 recognizes only the exact root key and a boolean true token. Positions are one-based lines and UTF-8 byte columns after BOM removal. Invalid UTF-8 is rejected. Parse errors never promote a partial declaration to an active finding.

XML comment checks accept well-formed fragments inside the configuration root. They report the first matching comment line. External resources and DTDs are disabled. Text checks recognize whole-line and inline `#`, `;`, `//` and `/* ... */` markers. Use = or : with unquoted names and values. The reported line is the first matching assignment. These text conventions are heuristic and do not establish active application behavior. Inline markers require preceding whitespace outside single and double quotes. Escaped quotes remain within a string. Text decoding accepts UTF-8 or BOM-marked UTF-16 and UTF-32.

## Implemented catalog

| ID | Category | Signal | Match meaning |
| --- | --- | --- | --- |
| J01 | Diagnostics | Logging/LogLevel/Default | Verbose default logging declared |
| J02 | Diagnostics | Logging/LogLevel/Microsoft | Verbose Microsoft logging declared |
| J03 | Diagnostics | Logging/LogLevel/Microsoft.AspNetCore | Verbose ASP.NET Core logging declared |
| J04 | Diagnostics | Logging/LogLevel/System | Verbose system logging declared |
| J05 | Diagnostics | Serilog/MinimumLevel/Default | Verbose Serilog logging declared |
| J06 | Diagnostics | Logging/Console/FormatterName | Recognized console log format declared |
| J07 | Configuration | Kestrel/AddServerHeader | Kestrel server header explicitly enabled |
| J08 | Configuration | Kestrel/AllowSynchronousIO | Synchronous Kestrel I/O explicitly enabled |
| J09 | Configuration | Kestrel/Limits/MaxRequestBodySize | Request-body limit above 64 MiB declared |
| J10 | Configuration | Kestrel/Limits/MaxRequestHeadersTotalSize | Request-header limit above 64 KiB declared |
| J11 | Configuration | Kestrel/Limits/MaxConcurrentConnections | Positive concurrent connection limit declared |
| J12 | Configuration | DetailedErrors | Detailed errors explicitly enabled |
| J13 | Configuration | Swagger/Enabled | Swagger explicitly enabled |
| J14 | Configuration | AllowedHosts | Unrestricted host setting declared |
| J15 | Diagnostics | HealthChecks/Enabled | Health checks explicitly enabled |
| J16 | Diagnostics | Metrics/Enabled | Metrics explicitly enabled |
| J17 | Diagnostics | OpenTelemetry/Enabled | OpenTelemetry explicitly enabled |
| J18 | Configuration | FeatureManagement | Feature-management section declared |
| J19 | Data handling | ConnectionStrings | Nonempty connection object declared. No values exported |
| J20 | Data handling | Security/CredentialStorage | Credential storage mode claimed by configuration, not verified |
| J21 | Comments | DetailedErrors in comment | A commented true declaration, independent of active settings |
| J22 | Comments | AllowedHosts in comment | A commented wildcard declaration, independent of active settings |
| J23 | Structure | JSON parse failure | First parser error position. Coverage stays malformed |
| J24 | Structure | DetailedErrors before failure | Unverified true token at the root before JSON parsing stopped |
| X01 | Diagnostics | system.web/compilation@debug | ASP.NET compilation debug enabled |
| X02 | Configuration | system.web/compilation@targetFramework | ASP.NET target framework declaration present |
| X03 | Configuration | system.web/customErrors@mode | Custom errors explicitly disabled |
| X04 | Configuration | system.webServer/httpErrors@errorMode | Detailed IIS HTTP errors declared |
| X05 | Diagnostics | system.webServer/httpLogging@dontLog | IIS HTTP logging explicitly disabled |
| X06 | Configuration | system.webServer/directoryBrowse@enabled | Directory browsing explicitly enabled |
| X07 | Configuration | system.webServer/security/access@sslFlags | TLS requirement explicitly declared |
| X08 | Configuration | system.web/httpRuntime@maxRequestLength | ASP.NET request limit above 64 MiB declared |
| X09 | Configuration | system.webServer/security/requestFiltering/requestLimits@maxAllowedContentLength | IIS request limit above 64 MiB declared |
| X10 | Configuration | system.webServer/security/requestFiltering@allowDoubleEscaping | Double escaping explicitly allowed by configuration |
| X11 | Diagnostics | system.webServer/aspNetCore@stdoutLogEnabled | ASP.NET Core stdout logging enabled |
| X12 | Configuration | system.webServer/aspNetCore@hostingModel | Recognized ASP.NET Core hosting model declared |
| X13 | Diagnostics | system.web/trace@enabled | ASP.NET trace explicitly enabled |
| X14 | Configuration | system.webServer/security/authentication/anonymousAuthentication@enabled | Anonymous authentication explicitly enabled |
| X15 | Data handling | connectionStrings | XML section present, contents unverified |
| X16 | Comments | compilation@debug | Commented debug=true |
| X17 | Comments | trace@enabled | Commented enabled=true |
| X18 | Comments | customErrors@mode | Commented mode=Off |
| T01 | Format hints | W3C fields header | W3C-style fields header |
| T02 | Format hints | W3C software or version header | W3C-style metadata header |
| T03 | Format hints | Common HTTP log line shape | Common HTTP log structure |
| T04 | Diagnostics | ISO-style timestamp line | Timestamped line present |
| T05 | Diagnostics | Severity label prefix | Diagnostic severity marker |
| T06 | Diagnostics | Stack frame shape | Stack-frame-like line |
| T07 | Diagnostics | .NET exception type shape | .NET exception-like line |
| T08 | Format hints | INI section shape | INI-style section header |
| T09 | Format hints | Key assignment shape | Key/value assignment structure, values not retained |
| T10 | Format hints | Technical CSV header | Diagnostic CSV header |
| T11 | Format hints | Technical TSV header | Diagnostic TSV header |
| T12 | Diagnostics | HTTP response line shape | HTTP status-line structure |
| T13 | Data handling | Sensitive key-like assignment | Potentially sensitive key label; does not prove a plaintext value |
| T14 | Data handling | Explicit credential_storage declaration | Credential storage mode claimed by text, not verified |
| T15 | Data handling | Recognized hash-envelope prefix | Hash-like envelope; neither hashing nor protection is verified |
| T16 | Comments | Debug | Commented true declaration |
| T17 | Comments | DetailedErrors | Commented true declaration |
| T18 | Comments | LogLevel | Commented Trace, Debug or Verbose |

The HTML findings panel has its own search (including rule ID and normalized status), category and evidence-status filters, a live count, and keyboard reset. Filters affect only the screen: print and the no-JavaScript view retain all findings.

The HTML table's **How it was inferred** column records the input format, the catalog-defined property/element path or text marker class, and the check that matched. Evidence states and explanations identify what was not verified (including actual secret storage); they never reproduce source values, lines, or excerpts. Older reports without a recorded basis display that explicitly.

## Supplemental project evidence

The project file reader tries a complete JSON object in text and up to 32 individual object lines mixed with plain text. It keeps the first result for each rule. A higher count marks coverage partial. JSON-looking samples in text are examples until verified. A malformed JSON or XML file keeps its failed status even if line-based checks recover a profile mismatch or a comment. XML parse failures cannot open linked files. Standalone inspect-config keeps the requested format.

These checks do not implement a general JSON5, YAML, TOML or INI grammar. A typed declaration may differ from a deployed value. Confidence describes evidence quality. It is not a probability of exposure.

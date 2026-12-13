using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using EMI.Domain;

namespace EMI.Reporting;

public static partial class ReportWriter
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    // The caller supplies a new, empty, access-controlled directory.
    public static void Write(ScanReport report, DirectoryInfo directory, ProjectReview? review = null)
    {
        string classification = review is not null || report.Runs.Any(run => run.Result.Observations.Any(
            observation => observation.Classification == DataClassification.Restricted))
            ? DataClassification.Restricted
            : DataClassification.Internal;
        var artifacts = new Dictionary<string, byte[]>
        {
            ["summary.json"] = JsonSerializer.SerializeToUtf8Bytes(report, Json),
            ["index.html"] = Encoding.UTF8.GetBytes(RenderHtml(report, classification, review))
        };
        var supplemental = review is null ? null : WriteReview(directory, review);
        var checksums = new StringBuilder();
        var entries = artifacts.Select(artifact =>
        {
            string sha256 = Convert.ToHexStringLower(SHA256.HashData(artifact.Value));
            checksums.Append(sha256).Append("  ").Append(artifact.Key).Append('\n');
            return new { path = artifact.Key, sizeBytes = artifact.Value.Length, sha256, classification };
        }).ToArray();

        foreach (var artifact in artifacts)
            WriteAtomic(directory, artifact.Key, artifact.Value);
        WriteAtomic(directory, "checksums.sha256", Encoding.UTF8.GetBytes(checksums.ToString()));
        var manifest = JsonSerializer.SerializeToNode(new
        {
            report.SchemaVersion, report.ToolVersion, report.ScanId, report.MachineId, report.Profile,
            report.Status, classification, generatedAtUtc = DateTimeOffset.UtcNow, artifacts = entries
        }, Json)!.AsObject();
        if (supplemental is not null) manifest["supplemental"] = JsonSerializer.SerializeToNode(supplemental, Json);
        WriteAtomic(directory, "manifest.json", JsonSerializer.SerializeToUtf8Bytes(manifest, Json));
    }

    private static void WriteAtomic(DirectoryInfo directory, string name, byte[] bytes)
    {
        string temporary = Path.Combine(directory.FullName, $".{name}.{Guid.NewGuid():N}.tmp");
        using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
        }
        File.Move(temporary, Path.Combine(directory.FullName, name));
    }

    private const string DashboardStyles = """
        :root{color-scheme:light;--surface:#fff;--background:#eef3f8;--text:#102338;--muted:#486077;--line:#c8d6e4;--accent:#004f94}
        *{box-sizing:border-box}
        body{margin:0;color:var(--text);background:var(--background);font:1rem/1.55 system-ui,sans-serif;overflow-wrap:anywhere}
        a{color:var(--accent);text-underline-offset:.18em}
        a:focus-visible,summary:focus-visible,.table-scroll:focus-visible{outline:3px solid #0065ac;outline-offset:3px;border-radius:.22rem}
        main:focus{outline:none}
        .wrap{width:min(100% - 2rem,75rem);margin-inline:auto}
        .skip-link{position:absolute;inset:auto auto auto 1rem;transform:translateY(-120%);padding:.55rem .85rem;color:var(--accent);background:white;z-index:1}
        .skip-link:focus{transform:translateY(.5rem)}
        .hero{background:#102e48;color:#f2f7fc;padding:clamp(1.7rem,5vw,3.8rem) 0}
        .eyebrow{margin:0 0 .4rem;color:#b9daf7;font-size:.81rem;font-weight:700;letter-spacing:.11em;text-transform:uppercase}
        h1{font-size:clamp(1.85rem,5vw,3.1rem);line-height:1.13;margin:0 0 .75rem;letter-spacing:-.03em}
        h2{font-size:clamp(1.3rem,3vw,1.65rem);line-height:1.2;margin:0 0 .65rem}
        .hero p:last-child{margin-bottom:0}
        .classification{display:inline-block;margin:1rem 0 0;padding:.24rem .7rem;border-radius:.4rem;background:#fff0d4;color:#62420a;font-weight:700}
        main{padding-block:1.2rem 2rem}
        .panel{background:var(--surface);border:1px solid var(--line);border-radius:.85rem;padding:clamp(.85rem,3vw,1.6rem);margin-bottom:1.1rem}
        .eyeline{color:var(--muted);margin:0 0 .85rem}
        .section-index ul{display:flex;flex-wrap:wrap;gap:.45rem 1rem;margin:0;padding:0;list-style:none}
        .section-index a{display:inline-block;padding:.35rem 0;font-weight:650}
        .kv,.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,8.6rem),1fr));gap:.55rem;margin:.9rem 0}
        .kv div,.stats div{padding:.68rem .78rem;border:1px solid var(--line);background:#f5f8fc;border-radius:.45rem;min-width:0}
        dt{font-size:.84rem;font-weight:650;color:var(--muted)} dd{margin:0;font-weight:650}
        .stats dd{font-size:1.27rem;font-variant-numeric:tabular-nums}
        .module-navigator{border-top:4px solid var(--accent);scroll-margin:1rem}
        .module-navigator h2{margin-bottom:.35rem}
        .module-filters{margin:.75rem 0 1rem;padding:.7rem;border:1px solid var(--line);border-radius:.55rem;background:#edf3f9}
        .filter-fields{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,1.3fr) auto;gap:.6rem;align-items:end}
        .findings-filter-fields{grid-template-columns:minmax(0,2fr) minmax(0,1.3fr) minmax(0,1.3fr) auto}
        .filter-fields label{display:grid;gap:.24rem;color:var(--text);font-weight:650;min-width:0}
        .filter-fields input,.filter-fields select,.filter-fields button{font:inherit;color:var(--text);background:var(--surface);border:1px solid #71869b;border-radius:.42rem;padding:.38rem .55rem;min-height:44px;min-width:0}
        .filter-fields button{cursor:pointer;justify-self:start}
        .filter-fields button:hover{background:#e8f1fb}
        .filter-fields :focus-visible{outline:3px solid #0065ac;outline-offset:3px}
        .filter-feedback{margin:.55rem 0 0;color:var(--muted);font-size:.87rem;font-weight:650}
        .filter-feedback[data-empty="true"]{color:#684707}
        @media(max-width:50rem){.findings-filter-fields{grid-template-columns:1fr}}
        @media(max-width:38rem){.filter-fields{grid-template-columns:1fr}}
        @media screen{.filter-excluded{display:none!important}}
        .module-index{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,17rem),1fr));gap:.5rem;list-style:none;margin:0;padding:0}
        .module-index li{min-width:0}
        .module-index a{display:grid;grid-template-columns:minmax(0,1fr) auto;align-content:center;align-items:start;gap:.35rem .5rem;min-height:55px;padding:.52rem .6rem;color:var(--text);background:#f8fafd;border:1px solid var(--line);border-radius:.5rem;text-decoration:none}
        .module-index a:hover{background:#e8f1fb;border-color:#7899ba}
        .module-index a:hover .module-name,.module-index a:focus-visible .module-name{text-decoration:underline}
        .module-label{display:flex;align-items:flex-start;gap:.45rem;min-width:0}
        .module-id{flex:none;padding:.04rem .3rem;border-radius:.27rem;background:#dce9f5;color:#204767;font-size:.81rem;font-weight:750;font-variant-numeric:tabular-nums}
        .module-name{min-width:0;line-height:1.28;font-weight:650}
        .module-index .badge{justify-self:end;text-align:center}
        .badge{display:inline-block;max-width:100%;padding:.08rem .43rem;border:1px solid #aebed0;border-radius:.28rem;background:#eef3f8;color:#233c54;font-size:.8rem;font-weight:700;text-decoration:none}
        .status-Success{background:#e2f5eb;color:#174e38;border-color:#95b9a7}
        .status-Partial{background:#fff1d2;color:#684707;border-color:#c3a265}
        .status-Failed,.status-AccessDenied{background:#fae8e8;color:#762d2d;border-color:#d6a1a1}
        .module{background:var(--surface);border:1px solid var(--line);border-radius:.65rem;margin:.55rem 0;padding:0 .8rem}
        .module[open]{padding-bottom:.55rem}
        .module summary:target{outline:2px solid var(--accent);outline-offset:-1px;border-radius:.35rem;background:#eef5fc}
        summary{cursor:pointer;min-height:44px;padding:.55rem .25rem;font-weight:700;scroll-margin:1rem}
        summary .badge{margin-inline-start:.35rem}
        .module-body{padding:.15rem .15rem .45rem}
        .module-body p{margin:.45rem 0}
        .meta{display:block;color:var(--muted);font-size:.86rem}
        .evidence-controls{margin-top:.7rem;padding:.65rem;background:#edf3f9;border:1px solid var(--line);border-radius:.45rem}
        .evidence-control-fields{display:flex;flex-wrap:wrap;gap:.45rem;align-items:end}
        .evidence-control-fields label{display:grid;min-width:0;flex:1 1 15rem;font-weight:650}
        .evidence-control-fields input,.evidence-control-fields select,.evidence-control-fields button{font:inherit;min-height:44px;min-width:0;max-width:100%;padding:.35rem .55rem;border:1px solid #71869b;border-radius:.35rem;background:var(--surface);color:var(--text)}
        .evidence-control-fields button:not(:disabled){cursor:pointer}
        .evidence-control-fields button:not(:disabled):hover{background:#e8f1fb}
        .evidence-control-fields :focus-visible{outline:3px solid #0065ac;outline-offset:3px}
        .evidence-control-fields button:disabled{background:#f2f5f8;color:#526477;border-color:#a5b4c3}
        .evidence-controls p{margin:.4rem 0 0;color:var(--muted);font-size:.87rem;font-weight:650}
        .evidence-controls p[data-empty="true"]{color:#684707}
        @media screen{.evidence-excluded{display:none!important}}
        .table-scroll{overflow:auto;max-width:100%;border:1px solid var(--line);border-radius:.42rem;margin-top:.7rem}
        table{width:100%;min-width:41rem;table-layout:fixed;border-collapse:collapse}
        col.evidence-key{width:16%}col.evidence-field{width:18%}col.evidence-value{width:25%}
        col.evidence-status{width:16%}col.evidence-source{width:25%}
        .value-unavailable{font-size:.86rem;color:var(--muted)}
        .evidence-status-label{line-height:1.35}
        .value-present{background:#e2f5eb;color:#174e38;border-color:#95b9a7}
        .value-limited{background:#fff1d2;color:#684707;border-color:#c3a265}
        .value-denied{background:#fae8e8;color:#762d2d;border-color:#d6a1a1}
        caption{text-align:start;padding:.55rem .65rem;font-weight:650;background:#e9f1f8}
        th,td{padding:.5rem .62rem;text-align:start;vertical-align:top;border-bottom:1px solid var(--line)}
        th{font-weight:650;background:#f0f5fa}
        tbody tr:last-child td{border-bottom:0}
        tbody tr:nth-child(even){background:#f8fafc}
        footer{border-top:1px solid var(--line);color:var(--muted);padding:1rem 0 1.5rem}
        @media(max-width:38rem){.wrap{width:calc(100% - 1rem)}.module{padding-inline:.55rem}.table-scroll{margin-inline:0}.evidence-control-fields label{flex-basis:100%}}
        @media print{
          :root{--surface:white;--background:white;--text:black;--muted:#272727;--line:#999;--accent:#164268}
          body{font-size:9pt}.wrap{width:100%;margin:0}.hero{background:white;color:black;padding:.25rem 0}.eyebrow{color:black}
          h1{font-size:21pt}h2{font-size:13pt;break-after:avoid}
          .skip-link,.jump,.screen-only{display:none}.panel,.module{border-radius:0;padding:.35rem;margin:.35rem 0}
          .table-scroll{overflow:visible}.module table{min-width:0}.module thead{display:table-header-group}
          tr,summary,.stats div,.kv div{break-inside:avoid}
        }
        """;

    private const string DashboardScript = """
        (() => {
          "use strict";
          const get = id => document.getElementById(id);
          const input = get("external19");
          if (!input) return;
          const status = get("status19"), preview = get("preview19"), save = get("save19");
          let generation = 0;
          function clearPreview() {
            generation++;
            input.value = "";
            status.textContent = preview.textContent = "";
            preview.hidden = save.hidden = true;
            if (save.hasAttribute("href")) URL.revokeObjectURL(save.href);
            save.removeAttribute("href");
          }
          get("clear19").addEventListener("click", clearPreview);
          input.addEventListener("change", async () => {
            const file = input.files[0];
            clearPreview();
            const current = generation;
            if (!file) return;
            if (file.size > 16 * 1024 * 1024) {
              status.textContent = "File exceeds 16 MiB. Select a smaller summary.";
              return;
            }
            status.textContent = "Reading summary…";
            try {
              const {scanInfo, summary} = JSON.parse(await file.text());
              if (current !== generation) return;
              const {cancelled, elapsedSeconds} = scanInfo;
              const {total} = summary;
              const levels = ["Critical", "High", "Medium", "Low", "Info"];
              const counts = levels.map(key => summary.bySeverity[key]);
              if (typeof cancelled !== "boolean" || !Number.isFinite(elapsedSeconds) || elapsedSeconds < 0 ||
                  ![total, ...counts].every(n => Number.isSafeInteger(n) && n >= 0) ||
                  counts.reduce((a,b) => a+b, 0) !== total) throw new Error();
              const bySeverity = Object.fromEntries(levels.map((key,i) => [key, counts[i]]));
              const data = JSON.stringify({scanInfo: {cancelled, elapsedSeconds}, summary: {total, bySeverity}}, null, 2);
              save.href = URL.createObjectURL(new Blob([data], {type: "application/json"}));
              preview.textContent = data;
              preview.hidden = save.hidden = false;
              status.textContent = (cancelled ? "Cancelled scan (partial)" : "External scan") +
                " · " + total + " findings · " + elapsedSeconds + " s";
            } catch {
              if (current === generation) status.textContent = "Invalid JSON or inconsistent scan summary.";
            }
          });
        })();
        (() => {
          "use strict";
          const panel = document.getElementById("module-filters");
          if (!panel) return;
          const query = document.getElementById("module-query");
          const status = document.getElementById("module-status");
          const reset = document.getElementById("module-reset");
          const feedback = document.getElementById("module-feedback");
          const normalize = value => value.normalize("NFKC").toLowerCase().trim().replace(/\s+/gu, " ");
          const modules = Array.from(document.querySelectorAll(".module-index li")).map(item => {
            const link = item.querySelector("a");
            const label = item.querySelector(".module-label");
            const target = document.getElementById(link.hash.slice(1));
            // Follow the native fragment link. After its default action, focus the closed summary
            // without toggling it or undoing the browser's scroll.
            link.addEventListener("click", event => {
              if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
              requestAnimationFrame(() => {
                if (location.hash !== link.hash || document.activeElement === target) return;
                // Do not steal focus if the user moved on after the native fragment action.
                if (document.activeElement === link || document.activeElement === document.body)
                  target.focus({ preventScroll: true });
              });
            });
            return {
              item, detail: target.closest("details"),
              label: normalize(label.textContent), status: item.dataset.status
            };
          });
          let activeModule;
          function showSelectedModule() {
            const selected = location.hash === "#module-navigation" ? activeModule :
              modules.find(module => module.item.querySelector("a").hash === location.hash);
            activeModule = selected;
            document.getElementById("report-main").classList.toggle("show-module", Boolean(selected));
            for (const module of modules) {
              module.detail.classList.toggle("inactive-module", Boolean(selected) && module !== selected);
              const link = module.item.querySelector("a");
              if (module === selected) link.setAttribute("aria-current", "location");
              else link.removeAttribute("aria-current");
            }
            if (selected) selected.detail.classList.remove("filter-excluded");
            if (selected && location.hash !== "#module-navigation") {
              // The target may have been display:none when the browser attempted fragment navigation.
              requestAnimationFrame(() => {
                const target = selected.detail.querySelector("summary");
                if (location.hash !== "#" + target.id) return;
                const current = document.activeElement;
                if (current === document.body || current === selected.item.querySelector("a"))
                  target.focus({ preventScroll: true });
                if (document.activeElement === target) target.scrollIntoView({ block: "nearest" });
              });
            }
          }
          function update() {
            const needle = normalize(query.value.slice(0, 160));
            let count = 0;
            for (const module of modules) {
              const show = module.label.includes(needle) && (!status.value || module.status === status.value);
              module.item.classList.toggle("filter-excluded", !show);
              module.detail.classList.toggle("filter-excluded", !show && module.item.querySelector("a").hash !== location.hash);
              if (show) count++;
            }
            feedback.dataset.empty = String(count === 0);
            feedback.textContent = count + " of " + modules.length + " modules shown." +
              (count === 0 ? " No matches. Try changing or clearing the filters." : "");
          }
          query.addEventListener("input", update);
          status.addEventListener("change", update);
          reset.addEventListener("click", () => {
            query.value = "";
            status.value = "";
            update();
            query.focus();
          });
          window.addEventListener("hashchange", () => { update(); showSelectedModule(); });
          update();
          showSelectedModule();
          panel.hidden = false;

          const findingControls = document.getElementById("finding-filters");
          if (findingControls) {
            const search = document.getElementById("finding-query");
            const category = document.getElementById("finding-category");
            const evidence = document.getElementById("finding-evidence");
            const clear = document.getElementById("finding-reset");
            const count = document.getElementById("finding-count");
            const rows = Array.from(document.querySelectorAll("#finding-table tbody > tr")).map(row => ({
              row, category: row.dataset.findingCategory, evidence: row.dataset.findingEvidence,
              text: normalize(Array.from(row.cells, cell => cell.textContent).join(" ") + " " + row.dataset.findingEvidence)
            }));
            const previous = document.getElementById("finding-prev");
            const next = document.getElementById("finding-next");
            const pageSize = 25;
            let current = 0;
            function filterFindings() {
              const terms = normalize(search.value.slice(0, 160)).split(" ").filter(Boolean);
              const matching = rows.filter(item => terms.every(term => item.text.includes(term)) &&
                  (!category.value || item.category === category.value) &&
                  (!evidence.value || item.evidence === evidence.value));
              const pageRows = matching.slice(current * pageSize, (current + 1) * pageSize);
              const included = new Set(pageRows);
              for (const item of rows) item.row.classList.toggle("filter-excluded", !included.has(item));
              if (previous) previous.disabled = current === 0;
              if (next) next.disabled = (current + 1) * pageSize >= matching.length;
              count.dataset.empty = String(matching.length === 0);
              count.textContent = current > 0
                ? (current * pageSize + 1) + "–" + (current * pageSize + pageRows.length) + " of " + matching.length +
                  " matching findings · " + rows.length + " total"
                : pageRows.length + " of " + rows.length + " findings shown." +
                  (matching.length === 0 ? " No findings match these filters."
                    : matching.length > pageSize ? " " + matching.length + " match the filters." : "");
            }
            function firstPage() { current = 0; filterFindings(); }
            search.addEventListener("input", firstPage);
            category.addEventListener("change", firstPage);
            evidence.addEventListener("change", firstPage);
            previous?.addEventListener("click", () => { current--; filterFindings(); if (previous.disabled) next.focus(); });
            next?.addEventListener("click", () => { current++; filterFindings(); if (next.disabled) previous.focus(); });
            clear.addEventListener("click", () => {
              search.value = "";
              category.value = "";
              evidence.value = "";
              firstPage();
              search.focus();
            });
            filterFindings();
            findingControls.hidden = false;
          }

          // Initialize each table only when its module is opened. Every row remains in the document,
          // including for printing and for browsers without JavaScript.
          for (const detail of document.querySelectorAll(".module")) {
            const controls = detail.querySelector(".evidence-controls");
            if (!controls) continue;
            const search = controls.querySelector("input");
            const valueStatus = controls.querySelector("select");
            const previous = controls.querySelector("[data-evidence-prev]");
            const next = controls.querySelector("[data-evidence-next]");
            const resetEvidence = controls.querySelector("[data-evidence-reset]");
            const info = controls.querySelector("[role=status]");
            const evidenceTable = document.getElementById(search.getAttribute("aria-controls"));
            if (!evidenceTable) continue;
            const rows = Array.from(evidenceTable.querySelectorAll("tbody > tr"));
            const pageSize = Number(controls.dataset.pageSize);
            let current = 0;
            let index;
            function page() {
              const terms = normalize(search.value.slice(0, 160)).split(" ").filter(Boolean);
              if (terms.length && !index) index = rows.map(row =>
                normalize(Array.from(row.cells, cell => cell.textContent).join(" ")));
              let matches = 0;
              for (let i = 0; i < rows.length; i++) {
                const match = terms.every(term => index[i].includes(term)) &&
                  (!valueStatus.value || rows[i].dataset.valueStatus === valueStatus.value);
                if (match) matches++;
                rows[i].classList.toggle("evidence-excluded", !match || matches <= current * pageSize || matches > (current + 1) * pageSize);
              }
              if (previous) previous.disabled = current === 0;
              if (next) next.disabled = matches <= (current + 1) * pageSize;
              resetEvidence.disabled = search.value === "" && valueStatus.value === "" && current === 0;
              const shown = Math.max(0, Math.min(matches - current * pageSize, pageSize));
              const position = current === 0 ? String(shown) :
                (current * pageSize + 1) + "–" + (current * pageSize + shown);
              info.dataset.empty = String(matches === 0);
              if (terms.length === 0 && !valueStatus.value) {
                info.textContent = "Showing " + position + " of " + rows.length + " evidence rows.";
              } else {
                const total = " " + rows.length + " rows in this module.";
                info.textContent = matches === 0 ? "No evidence matches these filters." + total
                    : "Showing " + position + " of " + matches + " matching " +
                      (matches === 1 ? "row." : "rows.") + total;
              }
            }
            search.addEventListener("input", () => { current = 0; page(); });
            valueStatus.addEventListener("change", () => { current = 0; page(); });
            previous?.addEventListener("click", () => {
              current--; page();
              if (previous.disabled) next.focus();
            });
            next?.addEventListener("click", () => {
              current++; page();
              if (next.disabled) previous.focus();
            });
            resetEvidence.addEventListener("click", () => {
              search.value = "";
              valueStatus.value = "";
              current = 0;
              page();
              search.focus();
            });
            function initialize() {
              if (!detail.open || !controls.hidden) return;
              page();
              controls.hidden = false;
            }
            detail.addEventListener("toggle", initialize);
            initialize();
          }
        })();
        """;

    private static string RenderHtml(ScanReport report, string classification, ProjectReview? review)
    {
        static string Html(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);
        static string Bidi(string? value) => "<bdi dir=\"auto\">" + Html(value) + "</bdi>";
        static string Utc(DateTimeOffset value) => value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);
        static string Status(RunStatus status) => "<span class=\"badge status-" + status + "\">" + status + "</span>";
        static string ValueStatusLabel(Observation observation) =>
            string.IsNullOrWhiteSpace(observation.ValueStatus) ? "Unspecified" : observation.ValueStatus;
        static string ValueStatusClass(string status) => status switch
        {
            "Present" => "value-present",
            "NotAccessible" or "AccessDenied" => "value-denied",
            "Unknown" or "Unavailable" or "Unresolved" or "NotCollected" or "NotSupported" => "value-limited",
            _ => "value-neutral"
        };
        static string Anchor(int index) => "module-" + Number(index + 1);
        const int EvidencePageSize = 100;

        // Browsers normalize CRLF before hashing inline stylesheet text. Hash the exact LF bytes
        // emitted below instead of allowing any inline CSS. Nothing in the style block is dynamic.
        var css = (DashboardStyles + "\n" + DashboardGlassStyles).Replace("\r\n", "\n", StringComparison.Ordinal);
        var script = (DashboardScript + "\n" + DashboardSummaryScript).Replace("\r\n", "\n", StringComparison.Ordinal);
        var dataRuns = report.Runs.Select((run, index) => (run, index))
            .Where(item => item.run.Collector.Id == "19")
            .SelectMany(item => item.run.Result.Observations
                .Where(row => row.Source == "Scoped non-Windows volume metadata" &&
                    row.Entity.StartsWith("fileSystem.dataScope.", StringComparison.Ordinal) &&
                    row.Classification == DataClassification.Restricted)
                .GroupBy(row => row.Entity)
                .Where(group => group.Any(row => row.Field == "dataInventoryCoverage"))
                .Select(group => (Index: item.index, Rows: group.ToArray())))
            .ToArray();
        static string ReadCount(Observation[] rows, string field)
        {
            var match = rows.Where(row => row.Field == field).Take(2).ToArray();
            return match is [{ Value: int value }] && value >= 0 ? Number(value) : "Not recorded";
        }
        static (string Label, string Files, string Folders)[] DataPurposeRules() =>
        [
            ("Configuration", "appsettings variants and recognized configuration extensions.", "A configuration, config or settings name prefix."),
            ("Data", "Structured data or database extensions such as .json, .csv or .sqlite.", "A data or database name prefix."),
            ("DiagnosticLog", "A .log or .etl extension.", "A log, logs or diagnostics name prefix."),
            ("Backup", "A backup extension such as .bak or .backup.", "A backup or backups name prefix."),
            ("Archive", "A recognized archive extension such as .zip, .7z or .tar.", "An archive or archives name prefix."),
            ("Deployment", "A deployment manifest or binary/package extension such as .deps.json, .dll or .msi.", "A bin, publish, deploy or releases name prefix."),
            ("Source", "A recognized source or project extension such as .cs, .csproj or .ts.", "A src or source name prefix."),
            ("StaticAsset", "A web asset, image or font extension such as .css, .svg or .woff2.", "An assets, static, wwwroot or images name prefix."),
            ("Test", "No file-extension rule assigns this category.", "A test, tests, spec or specs name prefix."),
            ("Document", "A .txt, .md or .pdf extension.", "A docs or documentation name prefix."),
            ("Unknown", "No known filename or extension rule matched.", "No known folder-name rule matched.")
        ];

        static string DataSelectionLabel(Observation[] rows, int selection)
        {
            var match = rows.Where(row => row.Field == "selectedDriveLetter").Take(2).ToArray();
            string label = "Selection " + Number(selection);
            return match is [{ ValueStatus: "Present", Value: string name }] &&
                name is [var drive, ':'] && char.IsAsciiLetter(drive)
                ? "Drive " + char.ToUpperInvariant(drive) + ": · " + label : label;
        }

        static string DataCoverage(Observation[] rows)
        {
            var matching = rows.Where(row => row.Field == "dataInventoryCoverage").Take(2).ToArray();
            return matching is [{ Value: string state }] ? state switch
            {
                "CompletedWithinScope" => "Completed within scope",
                "PartialCoverage" => "Partial coverage",
                "WindowsVolumeExcluded" => "Windows volume excluded",
                "UnverifiedOrUnavailableVolume" => "Volume unverified or unavailable",
                "AccessDenied" => "Access denied",
                "Unsupported" => "Unsupported",
                "NotAuthorized" => "Not authorized",
                _ => "Not recorded"
            } : "Not recorded";
        }

        var inference = report.Runs.SelectMany((run, index) => run.Result.Observations
                .Where(item => item.Source == "Bounded configuration inference" &&
                    item.Field.StartsWith("inference.", StringComparison.Ordinal) &&
                    item.EvidenceType == "Inferred" && item.Classification == DataClassification.Restricted)
                .Select(item => (Observation: item, ModuleIndex: index)))
            .ToArray();

        var inferenceBasis = report.Runs.SelectMany(run => run.Result.Observations)
            .Where(item => item.Source == "Bounded configuration inference" &&
                item.Field.StartsWith("inferenceBasis.", StringComparison.Ordinal) &&
                item.EvidenceType == "Inferred" && item.Classification == DataClassification.Restricted &&
                item.Value is string)
            .ToLookup(item => (item.Entity, Rule: item.Field["inferenceBasis.".Length..]),
                item => (string)item.Value!);
        string cssHash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(css)));
        string scriptHash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(script)));
        var page = new StringBuilder("""
            <!doctype html>
            <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; style-src 'sha256-
            """);
        page.Append(cssHash).Append("'; script-src 'sha256-").Append(scriptHash)
            .Append("'\"><title>Enterprise Machine Inspector</title><style>")
            .Append(css).Append("""
            </style></head><body>
            <a class="skip-link" href="#report-main">Skip to report overview</a>
            <div class="wrap dashboard-layout">
            <header class="hero"><div><p class="eyebrow">Offline report · Scan workspace</p>
            <h1>Enterprise Machine Inspector</h1></div>
            <div class="hero-actions"><p class="classification">
            """).Append("Classification: ").Append(Html(classification)).Append("""
            </p><button id="dashboard-menu" class="dashboard-menu screen-only" type="button" aria-controls="report-sidebar" aria-expanded="true" hidden>Report navigation</button></div></header>
            <aside class="report-sidebar" id="report-sidebar">
            <a class="dashboard-brand" href="#overview-heading"><span class="glass-mark" aria-hidden="true">EMI</span>
            <span>Machine Inspector<small>Inventory workspace</small></span></a>
            <nav class="panel section-index screen-only" aria-label="Report sections"><ul>
            """);
        foreach (var (anchor, label, icon, description) in new (string, string, string, string?)[]
        {
            ("overview-heading", "Scan overview", "overview", null),
            ("executive-brief", "Executive brief", "brief", null),
            ("machine-overview", "Machine inventory", "chip", null),
            ("storage-overview", "Drive capacity", "drive", null),
            ("network-overview", "Network & IP", "network", null),
            ("execution-coverage", "Execution coverage", "coverage", "execution-coverage-scope"),
            ("findings-heading", "Findings availability", "search", "findings-availability-note")
        })
        {
            page.Append("<li><a href=\"#").Append(anchor).Append('"');
            if (description is not null) page.Append(" aria-describedby=\"").Append(description).Append('"');
            page.Append('>').Append(Html(label)).Append(ReportIcon(icon)).Append("</a></li>");
        }
        page.Append("""
            </ul></nav>
            <nav id="module-navigation" class="panel jump module-navigator" aria-labelledby="navigation-heading" tabindex="-1">
            <h2 id="navigation-heading">
            """).Append(ReportIcon("layers")).Append("""
            Modules</h2>
            <p class="eyeline">Choose a module to show its details in the report.</p>
            <a class="data-root-link" href="#data-drive-heading" aria-describedby="data-drive-scope">
            """).Append(ReportIcon("folder")).Append("""
            <span class="module-id">19</span> Files &amp; folders</a>
            """);
        if (report.Runs.Count == 0)
            page.Append("<p>No module results were recorded.</p>");
        else
        {
            page.Append("""
                <div id="module-filters" class="module-filters" hidden>
                <div class="filter-fields">
                <label for="module-query">Search module ID or title<input id="module-query" type="search" maxlength="160" autocomplete="off"></label>
                <label for="module-status">Execution status<select id="module-status"><option value="">All statuses</option>
                """);
            foreach (var status in Enum.GetValues<RunStatus>())
                page.Append("<option value=\"").Append(status).Append("\">").Append(status).Append("</option>");
            page.Append("""
                </select></label><button id="module-reset" type="button">Clear filters</button>
                </div><p id="module-feedback" class="filter-feedback" role="status" aria-live="polite" aria-atomic="true"></p></div>
                <ul class="module-index" aria-label="Recorded modules">
                """);
            for (int i = 0; i < report.Runs.Count; i++)
            {
                var run = report.Runs[i];
                page.Append("<li data-status=\"").Append(run.Result.Status).Append("\"><a href=\"#")
                    .Append(Anchor(i)).Append("\"><span class=\"module-label\">").Append(ModuleIcon(run.Collector.Id))
                    .Append("<span class=\"module-id\">")
                    .Append(Bidi(run.Collector.Id)).Append("</span> <span class=\"module-name\">")
                    .Append(Bidi(run.Collector.Name)).Append("</span></span>")
                    .Append(Status(run.Result.Status)).Append("</a></li>");
            }
            page.Append("</ul>");
        }
        page.Append("""
            </nav></aside><main id="report-main" tabindex="-1"><div class="overview-panels">
            <section class="panel overview-lead" aria-labelledby="overview-heading">
            <p class="section-kicker">Report summary</p><h2 id="overview-heading" tabindex="-1">
            """).Append(ReportIcon("overview")).Append("""
            Scan overview</h2>
            <p class="eyeline">Review this machine snapshot and see what the scan could verify.</p><dl class="kv"><div><dt>Scan status</dt><dd>
            """).Append(Status(report.Status)).Append("</dd></div><div><dt>Profile</dt><dd>")
            .Append(Bidi(report.Profile)).Append("</dd></div><div><dt>Completed (UTC)</dt><dd><time datetime=\"")
            .Append(Utc(report.CompletedAtUtc)).Append("\">")
            .Append(report.CompletedAtUtc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture))
            .Append("</time></dd></div><div><dt>Elapsed</dt><dd>")
            .Append(report.CompletedAtUtc >= report.StartedAtUtc
                ? (report.CompletedAtUtc - report.StartedAtUtc).TotalSeconds.ToString("0.###", CultureInfo.InvariantCulture) + " s"
                : "Not recorded").Append("""
            </dd></div></dl></section>
            """);
        AppendExecutiveBrief(page, report, inference.Select(item => item.Observation).ToArray());
        AppendInventoryOverview(page, report);
        page.Append("""
            <section class="panel overview-coverage" aria-labelledby="execution-coverage">
            <p class="section-kicker">Scope &amp; limitations</p>
            <h2 id="execution-coverage" tabindex="-1" aria-describedby="execution-coverage-scope">
            """).Append(ReportIcon("coverage")).Append("""
            Execution coverage</h2>
            <p class="eyeline" id="execution-coverage-scope">Counts describe recorded execution. Modules absent from this report are not counted. Missing, denied, or unsupported evidence is not a finding.</p>
            <dl class="stats">
            """);

        var counts = report.Runs.CountBy(run => run.Result.Status).ToDictionary();
        page.Append("<div><dt>Recorded modules</dt><dd>").Append(Number(report.Runs.Count)).Append("</dd></div>");
        foreach (var status in Enum.GetValues<RunStatus>())
        {
            string label = status switch { RunStatus.NotSupported => "Unsupported", RunStatus.AccessDenied => "Denied", _ => status.ToString() };
            page.Append("<div><dt>").Append(label).Append("</dt><dd>")
                .Append(Number(counts.GetValueOrDefault(status))).Append("</dd></div>");
        }
        page.Append("</dl>");
        if (report.Runs.Count > 0)
        {
            int complete = counts.GetValueOrDefault(RunStatus.Success);
            var usable = complete + counts.GetValueOrDefault(RunStatus.Partial);
            page.Append("<div class=\"coverage-meter\"><label for=\"collector-coverage\">")
                .Append(Number(usable)).Append(" of ").Append(Number(report.Runs.Count))
                .Append(" recorded modules returned success or partial coverage</label><meter id=\"collector-coverage\" min=\"0\" max=\"")
                .Append(Number(report.Runs.Count)).Append("\" value=\"").Append(Number(usable))
                .Append("\"></meter><p class=\"meta\">This is not a completeness or security score.</p></div>");
        }
        page.Append("</section>");
        page.Append("""
            <section class="panel data-root-panel" aria-labelledby="data-drive-heading">
            <p class="section-kicker">Module 19 · Data inventory</p>
            <h2 id="data-drive-heading" tabindex="-1" aria-describedby="data-drive-scope">
            """).Append(ReportIcon("folder")).Append("""
            Files &amp; folders</h2>
            <details>
              <summary>Compare an external scan summary (JSON)</summary>
              <p>Local preview only. Counts are separate from EMI results. Reloading clears the preview. Maximum size 16 MiB.</p>
              <label>Scan report <input id="external19" type="file" accept=".json,application/json"></label>
              <button type="button" id="clear19">Clear preview</button>
              <p role="status" id="status19"></p>
              <pre id="preview19" hidden></pre>
              <a id="save19" download="module-19-summary.json" hidden>Save summary JSON</a>
            </details>
            <p class="eyeline" id="data-drive-scope">Inventory counts cover only selected non-Windows roots. Only approved inputs are assessed. Project reviews include local paths but no raw content. Unrecorded counts do not mean zero.</p>
            """);
        if (review is not null) AppendReview(page, review);
        var discoveryCounts = report.Runs.Where(run => run.Collector.Id == "19").SelectMany(run => run.Result.Observations)
            .Where(item => item.Entity == "projectInspection" && item.Source == "Scoped project metadata only" &&
                item.Classification == DataClassification.Restricted && item.Field == "discoveredContentNotAuthorizedCount")
            .Take(2).ToArray();
        if (discoveryCounts is [{ } discovered])
        {
            page.Append("<p><strong>Project discovery:</strong> ");
            if (discovered.Value is int candidates && candidates >= 0 && discovered.ValueStatus is "Present" or "Partial")
            {
                if (discovered.ValueStatus == "Partial") page.Append("At least ");
                page.Append(Number(candidates)).Append(" eligible file candidates were listed. ");
            }
            else page.Append("The number of eligible file candidates could not be established. ");
            page.Append("Their contents were not read or assessed by discovery.</p>");
        }

        var suppliedDataChecks = report.Runs.Where(run => run.Collector.Id == "19").SelectMany(run => run.Result.Observations)
            .Where(item => item.Entity == "suppliedDataConfiguration" && item.Source == "Bounded configuration inference" &&
                item.Classification == DataClassification.Restricted && item.Field == "configurationInferenceCoverage").Take(2).ToArray();
        if (suppliedDataChecks is [{ Value: string suppliedOutcome }])
            page.Append("<p><strong>Supplied file content:</strong> ").Append(Bidi(suppliedOutcome))
                .Append(". Only the explicit input was checked. <a href=\"#findings-heading\">See the criterion results and evidence</a>.</p>");
        else
        {
            int selectedFileLimit = review?.Files.Count ?? ExplicitTextSelectionLimits.MaximumFiles;
            var selectedChecks = report.Runs.Where(run => run.Collector.Id == "19").SelectMany(run => run.Result.Observations)
                .Where(item => item.Entity.StartsWith("selectedDataText.", StringComparison.Ordinal) &&
                    item.Source == "Bounded configuration inference" && item.Classification == DataClassification.Restricted &&
                    item.Field == "configurationInferenceCoverage").Take(selectedFileLimit).ToArray();
            if (selectedChecks.Length == 0 && review is not null)
                page.Append("<p>Project folder discovery does not assess file contents. Use explicitly selected files to run content checks.</p>");
            else if (selectedChecks.Length == 0)
                page.Append("<p><strong>File content:</strong> Not assessed by the drive scan. Only metadata was checked when roots were selected. To include criterion results in a new report, supply an explicitly selected file to inspect-config or use the exact-file scan options.</p>");
            else
            {
                var selectedFindings = inference.Where(item => report.Runs[item.ModuleIndex].Collector.Id == "19")
                    .Select(item => item.Observation).ToLookup(item => item.Entity, StringComparer.Ordinal);
                page.Append("<p><strong>Confirmed file content:</strong> Results from the selected inputs are listed below. No match is not a security clearance.</p>");
                OpenGrid(page, "selected-file-coverage", "Text content checks by selected file",
                    ["File", "Content assessment", "Criterion", "Result", "How it was inferred"]);
                foreach (var check in selectedChecks)
                {
                    if (!int.TryParse(check.Entity.AsSpan("selectedDataText.".Length), NumberStyles.None,
                            CultureInfo.InvariantCulture, out int number) ||
                        number < 1 || number > selectedFileLimit)
                        continue;
                    string outcome = check.Value switch
                    {
                        "Evaluated" => "Content checked",
                        "FileSizeLimitExceeded" => "File exceeded the size limit; content was not evaluated",
                        "AccessDenied" => "Access denied; content was not evaluated",
                        "UnavailableOrExcluded" => "File unavailable or excluded; content was not evaluated",
                        "WindowsVolumeExcluded" => "Windows volume excluded; content was not evaluated",
                        "UnsupportedFormat" => "Unsupported format; content was not evaluated",
                        "PartialCoverage" => "Partial content check. Embedded document limit reached",
                        "Malformed" => "Parsing failed. Structured analysis incomplete",
                        "InvalidEncoding" => "Text encoding not supported; no criteria evaluated",
                        "Empty" => "File empty; no criteria evaluated",
                        "LimitExceeded" => "Analysis limit reached; no criteria evaluated",
                        "UnsupportedShape" or "UnsupportedInput" => "Input structure not supported; no criteria evaluated",
                        "ExternalDeclaration" => "External declaration not followed; no criteria evaluated",
                        "Unsupported" => "Content reading not supported on this platform",
                        "ScopeRejected" => "File outside the approved scope; content was not evaluated",
                        "SourceChanged" => "File changed during the check; content was not evaluated",
                        _ => "Content assessment incomplete"
                    };
                    var found = selectedFindings[check.Entity].OrderBy(row => row.Field, StringComparer.Ordinal).ToArray();
                    if (found.Length == 0)
                    {
                        page.Append("<tr><td>Selected file ").Append(Number(number)).Append("</td><td>")
                            .Append(Bidi(outcome)).Append("</td><td>Not applicable</td><td>")
                            .Append(check.Value is "Evaluated" ? "No criterion matched" : "No results available")
                            .Append("</td><td>Not applicable</td></tr>");
                        continue;
                    }
                    foreach (var row in found)
                    {
                        string rule = row.Field["inference.".Length..];
                        var basis = inferenceBasis[(row.Entity, rule)].Distinct(StringComparer.Ordinal).Take(2).ToArray();
                        page.Append("<tr><td>Selected file ").Append(Number(number)).Append("</td><td>")
                            .Append(Bidi(outcome)).Append("</td><td>").Append(Bidi(rule)).Append("</td><td>")
                            .Append(Bidi(Convert.ToString(row.Value, CultureInfo.InvariantCulture) ?? ""))
                            .Append(" · ").Append(Bidi(InferenceOutcomeLabel(row.ValueStatus))).Append("</td><td>")
                            .Append(Bidi(basis is [var recorded] ? recorded : "Basis not recorded")).Append("</td></tr>");
                    }
                }
                CloseGrid(page);
            }
        }
        if (dataRuns.Length == 0)
            page.Append("<p>No scoped file and folder results were recorded in this scan.</p>");
        else
        {
            page.Append("""
                <div class="table-scroll" tabindex="0" role="region" aria-label="Data drive coverage">
                <table id="data-drive-summary" data-summary-grid><caption>Coverage by selected data root</caption><thead><tr>
                <th scope="col">Selection</th><th scope="col">Coverage</th><th scope="col">Entries examined</th>
                <th scope="col">Files</th><th scope="col">Folders</th><th scope="col">Limits and gaps</th></tr></thead><tbody>
                """);
            for (int i = 0; i < dataRuns.Length; i++)
            {
                var (index, rows) = dataRuns[i];
                page.Append("<tr><th scope=\"row\"><a href=\"#").Append(Anchor(index)).Append("\">")
                    .Append(Bidi(DataSelectionLabel(rows, i + 1))).Append("</a></th><td>").Append(Bidi(DataCoverage(rows))).Append("</td><td>")
                    .Append(Bidi(ReadCount(rows, "examinedEntryCount"))).Append("</td><td>")
                    .Append(Bidi(ReadCount(rows, "observedFileCount"))).Append("</td><td>")
                    .Append(Bidi(ReadCount(rows, "observedFolderCount"))).Append("</td><td>");
                if (rows.Any(row => row.Field == "entryLimitReached" && row.Value is true))
                    page.Append("<strong>Entry cap reached.</strong> Unvisited entries are not included. ");
                if (rows.Any(row => row.Field == "examinedEntryCount"))
                {
                    if (rows.Any(row => row.Field == "directoryCandidateBudget"))
                    {
                        page.Append("Candidates checked: ").Append(Bidi(ReadCount(rows, "candidateEntriesExamined")))
                            .Append("; per-folder candidate window: ").Append(Bidi(ReadCount(rows, "directoryCandidateBudget")))
                            .Append("; files retained per folder: ").Append(Bidi(ReadCount(rows, "directoryRetainedFileBudget")))
                            .Append("; known files omitted: ").Append(Bidi(ReadCount(rows, "knownOmittedFileCount")))
                            .Append("; folders at the candidate limit: ").Append(Bidi(ReadCount(rows, "saturatedDirectoryCandidateWindowCount")))
                            .Append(". Counts in the entries column describe the retained traversal, not all candidates. ");
                    }
                    page.Append("Entry budget: ").Append(Bidi(ReadCount(rows, "entryBudget")))
                        .Append("; depth budget: ").Append(Bidi(ReadCount(rows, "depthBudget")))
                        .Append("; depth-limited: ").Append(Bidi(ReadCount(rows, "depthLimitedDirectoryCount")))
                        .Append("; unreadable: ").Append(Bidi(ReadCount(rows, "unreadableDirectoryCount")))
                        .Append("; skipped links: ").Append(Bidi(ReadCount(rows, "skippedReparseEntryCount")))
                        .Append("; protected: ").Append(Bidi(ReadCount(rows, "protectedEntryCount"))).Append('.');
                }
                else page.Append("No inventory counts were recorded.");
                page.Append("</td></tr>");
            }
            page.Append("</tbody></table></div>");
            var categories = dataRuns.SelectMany((run, selection) => DataPurposeRules().SelectMany(rule =>
                new[] { (Selection: DataSelectionLabel(run.Rows, selection + 1), Kind: "File", Purpose: rule.Label, Rule: rule.Files,
                         Count: ReadCount(run.Rows, "inferredFile" + rule.Label + "Count")),
                        (Selection: DataSelectionLabel(run.Rows, selection + 1), Kind: "Folder", Purpose: rule.Label, Rule: rule.Folders,
                         Count: ReadCount(run.Rows, "inferredFolder" + rule.Label + "Count")) }))
                .Where(item => item.Count != "Not recorded" && item.Count != "0").ToArray();
            page.Append("""
                <h3 id="data-purpose-heading">What was checked</h3>
                <p class="eyeline">File-name and extension patterns or folder-name prefixes were checked in memory. Counts below are hints about purpose, not inspection of contents or proof of a file type. Protected locations and links are not followed.</p>
                """);
            if (dataRuns.Any(item => item.Rows.Any(row => row.Field == "directoryCandidateBudget")))
                page.Append("""
                    <p class="eyeline">Within each sampled folder, configuration and text metadata are prioritized before media and archives. Entries outside the candidate window are unknown. For individual file content and criteria, use the separate inspect-config command with a specifically supplied supported file.</p>
                    """);

            if (categories.Length == 0)
                page.Append("<p>No category counts were recorded for the selected roots.</p>");
            else
            {
                OpenGrid(page, "data-purpose-grid", "Files and folders by inferred purpose",
                    ["Selection", "Entry type", "Inferred purpose", "Count", "What was checked"]);
                foreach (var item in categories)
                    page.Append("<tr><td>").Append(Bidi(item.Selection)).Append("</td><td>").Append(Html(item.Kind))
                        .Append("</td><td>").Append(Html(item.Purpose == "Unknown" ? "Unclassified" : item.Purpose))
                        .Append("</td><td>").Append(Html(item.Count)).Append("</td><td>")
                        .Append(Html(item.Rule)).Append("</td></tr>");
                CloseGrid(page);
            }
        }
        page.Append("</section>");

        static string InferenceOutcomeLabel(string outcome) => outcome switch
        {
            "SignalObserved" => "Matching declaration",
            "InferredFromStructure" => "Structure inferred",
            "PotentiallySensitiveLabel" => "Potentially sensitive label",
            "HashLikeNotVerified" => "Hash-like, not verified",
            "DeclaredPlaintextUnverified" => "Plaintext declared, not verified",
            "DeclaredHashedUnverified" => "Hashing declared, not verified",
            "DeclaredEncryptedUnverified" => "Encryption declared, not verified",
            "DeclaredExternalReferenceUnverified" => "External reference declared, not verified",
            "SupplementalEvidence" => "Supplemental match, unverified",
            "ProfileMismatch" => "Outside review profile",
            "Commented" => "Comment only",
            "ParseFailure" => "Parsing failed",
            "IncompleteDeclaration" => "Incomplete input, unverified",
            "AmbiguousDeclaration" => "Ambiguous declaration",
            "ExternalDeclaration" => "External declaration, not read",
            _ => "Unverified"
        };
        page.Append("""
            <section class="panel" aria-labelledby="findings-heading">
            <h2 id="findings-heading" tabindex="-1" aria-describedby="findings-availability-note">
            """).Append(ReportIcon("search")).Append("""
            Findings availability</h2>
            """);
        if (inference.Length == 0)
            page.Append("<p id=\"findings-availability-note\">This inventory report does not evaluate findings, severity, or compliance.</p>");
        else
        {
            page.Append("""
                <p id="findings-availability-note">Configuration and text inference matches are grouped below. They are declarations or structural hints, not proof of effective settings, secret contents, or protection.</p>
                <dl class="stats">
                """);
            foreach (var group in inference.GroupBy(item => item.Observation.Unit ?? "Other").OrderBy(group => group.Key, StringComparer.Ordinal))
                page.Append("<div><dt>").Append(Bidi(group.Key)).Append("</dt><dd>")
                    .Append(Number(group.Count())).Append("</dd></div>");
            page.Append("""
                </dl><div id="finding-filters" class="evidence-controls screen-only" hidden role="group" aria-labelledby="findings-heading">
                <div class="filter-fields findings-filter-fields">
                <label for="finding-query">Search findings<input id="finding-query" type="search" maxlength="160" autocomplete="off" aria-controls="finding-table"></label>
                <label for="finding-category">Category<select id="finding-category" aria-label="Finding category" aria-controls="finding-table"><option value="">All categories</option>
                """);
            foreach (var category in inference.Select(item => item.Observation.Unit ?? "Other").Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
                page.Append("<option value=\"").Append(Html(category)).Append("\">").Append(Html(category)).Append("</option>");
            page.Append("""
                </select></label><label for="finding-evidence">Evidence status<select id="finding-evidence" aria-label="Finding evidence status" aria-controls="finding-table"><option value="">All evidence statuses</option>
                """);
            foreach (var evidenceStatus in inference.Select(item => item.Observation.ValueStatus).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
                page.Append("<option value=\"").Append(Html(evidenceStatus)).Append("\">")
                    .Append(Html(InferenceOutcomeLabel(evidenceStatus))).Append("</option>");
            page.Append("""
                </select></label><button id="finding-reset" type="button" aria-controls="finding-table">Clear finding filters</button>
                </div>
                """);
            if (inference.Length > 25)
                page.Append("<div class=\"evidence-control-fields finding-pages\"><button id=\"finding-prev\" type=\"button\">Previous page</button>" +
                    "<button id=\"finding-next\" type=\"button\">Next page</button></div>");
            page.Append("""
                <p id="finding-count" class="filter-feedback" role="status" aria-live="polite" aria-atomic="true"></p></div>
                <div class="table-scroll" tabindex="0" role="region" aria-label="Configuration inference findings">
                <table id="finding-table"><caption>Configuration inference findings</caption><thead><tr>
                <th scope="col">Category</th><th scope="col">Input</th><th scope="col">Rule</th>
                <th scope="col">Finding</th><th scope="col">Evidence status</th><th scope="col">How it was inferred</th><th scope="col">Module evidence</th></tr></thead><tbody>
                """);
            foreach (var (item, moduleIndex) in inference.OrderBy(item => item.Observation.Unit, StringComparer.Ordinal)
                .ThenBy(item => item.Observation.Field, StringComparer.Ordinal))
            {
                var basis = inferenceBasis[(item.Entity, item.Field["inference.".Length..])].Distinct(StringComparer.Ordinal).Take(2).ToArray();
                page.Append("<tr data-finding-category=\"").Append(Html(item.Unit ?? "Other"))
                    .Append("\" data-finding-evidence=\"").Append(Html(item.ValueStatus)).Append("\"><td>")
                    .Append(Bidi(item.Unit ?? "Other")).Append("</td><td>")
                    .Append(Bidi(item.Entity)).Append("</td><td>").Append(Bidi(item.Field["inference.".Length..]))
                    .Append("</td><td>").Append(Bidi(Convert.ToString(item.Value, CultureInfo.InvariantCulture) ?? ""))
                    .Append("</td><td><span class=\"badge\">")
                    .Append(Bidi(InferenceOutcomeLabel(item.ValueStatus))).Append("</span></td><td>")
                    .Append(Bidi(basis is [var recorded] ? recorded : "Basis not recorded")).Append("</td><td><a href=\"#")
                    .Append(Anchor(moduleIndex)).Append("\">Module ").Append(Bidi(report.Runs[moduleIndex].Collector.Id))
                    .Append("</a></td></tr>");
            }
            page.Append("</tbody></table></div>");
        }
        page.Append("""
            <p class="eyeline">Execution statuses describe what the scan could observe. Missing, denied and unsupported evidence do not imply a healthy system.</p>
            </section></div>
            """);
        page.Append("""
            <section class="module-workspace" aria-labelledby="module-heading"><div class="workspace-heading">
            <h2 id="module-heading" tabindex="-1">
            """).Append(ReportIcon("layers")).Append("""
            Module details</h2><a class="screen-only all-modules" href="#module-heading">Show all modules</a></div>
            """);
        if (report.Runs.Count == 0)
            page.Append("<p>No observation detail is available.</p>");
        else
            page.Append("<p class=\"eyeline screen-only\">Module details start closed. Open the sections you want to read or print. Printing ignores filters, but only open sections include observation detail. You can scroll wide evidence tables horizontally.</p>");

        for (int i = 0; i < report.Runs.Count; i++)
        {
            var run = report.Runs[i];
            page.Append("<details class=\"module\"><summary id=\"").Append(Anchor(i)).Append("\" tabindex=\"0\">")
                .Append(ModuleIcon(run.Collector.Id)).Append(Bidi(run.Collector.Id)).Append(" · ").Append(Bidi(run.Collector.Name))
                .Append(Status(run.Result.Status)).Append("</summary><div class=\"module-body\">")
                .Append("<p class=\"jump\"><a href=\"#module-navigation\">Back to module navigation</a></p>")
                .Append("<p><strong>Coverage:</strong> ").Append(Bidi(run.Result.Coverage)).Append("</p><p class=\"meta\">Collector version: ")
                .Append(Bidi(run.Collector.Version)).Append("</p>");
            string? coverageMeaning = run.Result.Status switch
            {
                RunStatus.NotSupported when run.Result.Coverage == "Collector is pending in the roadmap." =>
                    "Not implemented in this build. The module was not run; this does not mean the feature is absent.",
                RunStatus.NotSupported =>
                    "This collection method was unavailable. The reason is shown above when recorded; absence was not established.",
                RunStatus.AccessDenied =>
                    "Access was denied. The unavailable data was not assessed; it may still be present.",
                RunStatus.Skipped => "This module was skipped; no conclusion about presence or absence was made.",
                RunStatus.Success when run.Result.Observations.Count == 0 =>
                    "The module completed without reporting observations; that alone does not establish absence.",
                _ => null
            };
            if (coverageMeaning is not null)
                page.Append("<p class=\"eyeline\"><strong>What this means:</strong> ").Append(Html(coverageMeaning)).Append("</p>");
            if (run.Collector.Id == "19" && dataRuns.Length > 0)
                page.Append("<p><a href=\"#data-drive-heading\">Open the Files &amp; folders summary</a> for coverage, exclusions and how entries were categorized.</p>");
            if (run.Result.ErrorCode is { } error)
                page.Append("<p class=\"meta\">Result code: ").Append(Bidi(error)).Append("</p>");
            if (run.Collector.Id == "09")
                AppendServiceScopeGrid(page, run.Result.Observations, i + 1);
            if (run.Collector.Id == "16")
                AppendLogDirectoryGrid(page, run.Result.Observations, i + 1);
            if (run.Result.Observations.Count == 0)
                page.Append("<p class=\"eyeline\">No observations recorded for this module.</p>");
            else
            {
                string suffix = Number(i + 1);
                string searchId = "evidence-search-" + suffix;
                string statusId = "evidence-status-" + suffix;
                string tableId = "evidence-table-" + suffix;
                string captionId = "evidence-caption-" + suffix;
                page.Append("<div class=\"evidence-controls screen-only\" hidden role=\"group\" aria-labelledby=\"")
                    .Append(Anchor(i)).Append("\" data-page-size=\"").Append(Number(EvidencePageSize)).Append("\"><div class=\"evidence-control-fields\"><label for=\"")
                    .Append(searchId).Append("\">Search evidence in this module<input id=\"").Append(searchId)
                    .Append("\" type=\"search\" maxlength=\"160\" autocomplete=\"off\" aria-controls=\"").Append(tableId)
                    .Append("\"></label><label for=\"").Append(statusId)
                    .Append("\">Value status<select id=\"").Append(statusId).Append("\" aria-controls=\"").Append(tableId)
                    .Append("\"><option value=\"\">All value statuses</option>");
                foreach (string valueStatus in run.Result.Observations.Select(ValueStatusLabel)
                    .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
                    page.Append("<option value=\"").Append(Html(valueStatus)).Append("\">").Append(Html(valueStatus)).Append("</option>");
                page.Append("</select></label>");
                if (run.Result.Observations.Count > EvidencePageSize)
                    page.Append("<button type=\"button\" data-evidence-prev>Previous page</button><button type=\"button\" data-evidence-next>Next page</button>");
                page.Append("<button type=\"button\" data-evidence-reset>Reset evidence view</button>")
                    .Append("</div><p role=\"status\" aria-live=\"polite\" aria-atomic=\"true\"></p></div>");
                page.Append("<div class=\"table-scroll\" tabindex=\"0\" role=\"region\" aria-labelledby=\"")
                    .Append(captionId).Append(' ').Append(Anchor(i)).Append("\"><table id=\"").Append(tableId)
                    .Append("\"><caption id=\"").Append(captionId).Append("""
                    ">Recorded observations</caption>
                    <colgroup><col class="evidence-key"><col class="evidence-field"><col class="evidence-value"><col class="evidence-status"><col class="evidence-source"></colgroup>
                    <thead><tr><th scope="col">Entity</th><th scope="col">Field</th><th scope="col">Value</th><th scope="col">Value status</th><th scope="col">Source and provenance</th></tr></thead><tbody>
                    """);
                foreach (var observation in run.Result.Observations)
                {
                    string valueStatus = ValueStatusLabel(observation);
                    page.Append("<tr data-value-status=\"").Append(Html(valueStatus)).Append("\"><td>")
                        .Append(Bidi(observation.Entity)).Append("</td><td>").Append(Bidi(observation.Field)).Append("</td><td>");
                    if (observation.Value is null)
                        page.Append("<span class=\"value-unavailable\">Not recorded</span>");
                    else
                    {
                        page.Append(Bidi(Convert.ToString(observation.Value, CultureInfo.InvariantCulture)));
                        if (!string.IsNullOrEmpty(observation.Unit))
                            page.Append(" ").Append(Bidi(observation.Unit));
                    }
                    page.Append("</td><td><span class=\"badge evidence-status-label ").Append(ValueStatusClass(valueStatus))
                        .Append("\">").Append(Bidi(valueStatus)).Append("</span></td><td>").Append(Bidi(observation.Source))
                        .Append("<span class=\"meta\">").Append(Bidi(observation.EvidenceType))
                        .Append(" · ").Append(Bidi(observation.Confidence)).Append(" · ")
                        .Append(Bidi(observation.Classification)).Append("</span><time class=\"meta\" datetime=\"")
                        .Append(Utc(observation.ObservedAtUtc)).Append("\">").Append(Utc(observation.ObservedAtUtc))
                        .Append("</time></td></tr>");
                }
                page.Append("</tbody></table></div>");
            }
            page.Append("</div></details>");
        }
        return page.Append("""
            </section><p class="jump"><a href="#module-navigation">Back to module navigation</a></p></main></div>
            <footer><div class="wrap">EMI offline report · Handle this bundle according to its classification.</div></footer>
            <script>
            """).Append(script).Append("</script></body></html>").ToString();
    }
}

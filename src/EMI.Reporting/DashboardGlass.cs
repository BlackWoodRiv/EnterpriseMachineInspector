namespace EMI.Reporting;

public static partial class ReportWriter
{
    private const string DashboardGlassStyles = """
        .section-kicker{margin:0 0 .4rem;color:#00665b;letter-spacing:.13em;text-transform:uppercase;font-size:.72rem;font-weight:800}
        .dashboard-layout{display:grid;grid-template-columns:16.5rem minmax(0,1fr);align-items:start;gap:1.15rem;max-width:100rem;width:calc(100% - 2rem);padding-block:1.15rem}
        .report-sidebar{min-width:0}
        .dashboard-layout main{padding-block:0;min-width:0}
        .workspace-heading{display:flex;align-items:baseline;justify-content:space-between;flex-wrap:wrap;gap:.45rem 1rem;margin:1.1rem 0 .45rem}
        .workspace-heading h2{margin:0}
        .all-modules{font-weight:650;font-size:.87rem}
        .data-root-link{display:block;color:var(--text);padding:.55rem .6rem;border:1px solid var(--line);border-radius:.5rem;
          margin:.55rem 0;background:#f8fafd;text-decoration:none;font-weight:650}
        .data-root-link:hover{background:#e8f1fb;text-decoration:underline}
        .module-index a[aria-current],.data-root-link[aria-current]{background:#e2f5ee;border-color:#207b63;box-shadow:inset 3px 0 #207b63}
        .module-navigator .module-index{grid-template-columns:1fr}
        .module-navigator .filter-fields{grid-template-columns:1fr}
        .module-navigator .eyeline{font-size:.875rem}
        .module-navigator .module-index a{grid-template-columns:minmax(0,1fr);min-height:44px}
        .module-navigator .module-index .badge{justify-self:start;margin-inline-start:1.8rem}
        .module-navigator .module-index{max-height:23rem;overflow:auto;padding:.22rem}
        .report-sidebar .panel{padding:.8rem}
        .inventory-metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,13rem),1fr));gap:.75rem}
        .inventory-metrics .metric{min-width:0;background:#f6fafc;border:1px solid var(--line);border-radius:.7rem;padding:.8rem}
        .inventory-metrics dd{font-size:clamp(1.05rem,2vw,1.35rem);line-height:1.3;margin:.2rem 0 .35rem}
        .inventory-metrics .meta{font-weight:450}
        .stats{grid-template-columns:repeat(auto-fit,minmax(min(100%,6rem),1fr))}
        .kv div,.stats div{padding:.55rem .65rem}
        .coverage-meter{display:grid;gap:.2rem;margin-top:.7rem;padding:.7rem .8rem;border:1px solid var(--line);border-radius:.6rem}
        .coverage-meter label{font-weight:650}
        .coverage-meter meter{width:100%;max-width:27rem}
        .coverage-meter p{margin:0}
        .finding-pages{margin-top:.55rem}
        meter{vertical-align:middle;width:6rem;height:.85rem;accent-color:#147363}
        meter::-webkit-meter-optimum-value{background:#147363}
        meter::-moz-meter-bar{background:#147363}
        @media screen{
          :root{--surface:#fff;--background:#e8f4f3;--line:#c8dde1;--accent:#075480;--text:#102938;--muted:#415d6b}
          body{background-image:radial-gradient(ellipse at 18% 22rem,#b7dced80,transparent 38rem),radial-gradient(ellipse at 95% 33rem,#bcebe280,transparent 42rem)}
          .hero{background:#0d344a;padding:clamp(1rem,3vw,2.2rem) 0}
          .hero h1{margin-bottom:.4rem}
          .hero p:not(.eyebrow):not(.classification){margin:.25rem 0 .45rem}
          .hero .wrap,footer .wrap{width:min(100% - 2rem,100rem)}
          .hero .wrap{border-inline-start:4px solid #6be4bf;padding-inline-start:1rem}
          .hero h1{font-size:clamp(1.75rem,4vw,3rem)}
          .classification{margin-top:.25rem}
          .overview-panels .panel{background:rgba(255,255,255,.82);backdrop-filter:blur(16px);box-shadow:0 .55rem 1.65rem #15586513}
          .section-index ul{display:grid;grid-template-columns:1fr}
          .section-index a{padding:.12rem .2rem}
          .panel,.module{border-radius:1rem}
          .show-module .overview-panels,.inactive-module{display:none!important}
          .show-data-root .overview-panels > :not(.data-root-panel),.show-data-root .module-workspace{display:none!important}
          .show-module .workspace-heading{margin-top:.1rem}
          .skip-link{z-index:5}
        }
        @media screen and (min-width:65rem){
          .report-sidebar{position:sticky;top:.7rem;max-height:calc(100dvh - 1.4rem);overflow:auto;padding:.25rem}
          .overview-panels .inventory-overview{border-top:3px solid #258c79}
        }
        @media screen and (max-width:60rem){
          .dashboard-layout{grid-template-columns:minmax(0,1fr);width:calc(100% - 1rem);gap:0}
          .report-sidebar .section-index ul{grid-template-columns:repeat(auto-fit,minmax(8.5rem,1fr))}
          .module-navigator .module-index{max-height:8.5rem}
          .module-navigator .filter-fields{grid-template-columns:minmax(0,1fr) auto}
          .module-navigator .filter-fields label:first-child{grid-column:1/-1}
          .module-navigator .eyeline{display:none}
          .report-sidebar .panel{margin-bottom:.65rem}
          .hero .classification{font-size:.8rem}
          .module-navigator .module-index a{grid-template-columns:minmax(0,1fr) auto}
          .module-navigator .module-index .badge{margin-inline-start:0}
        }
        @media print{
          .dashboard-layout{display:block;width:100%;padding:0}
          .report-sidebar{display:none}
          .dashboard-layout table{min-width:0}
          .inventory-metrics{grid-template-columns:repeat(4,minmax(0,1fr))}
        }
        """;

    private const string DashboardSummaryScript = """
        (() => {
          "use strict";
          const normalize = value => value.normalize("NFKC").toLowerCase().trim().replace(/s+/gu, " ");
          function button(label) {
            const node = document.createElement("button");
            node.type = "button";
            node.textContent = label;
            return node;
          }
          const dataRootLink = document.querySelector(".data-root-link");
          const main = document.getElementById("report-main");
          function showDataRoot() {
            const show = location.hash === dataRootLink.hash;
            main.classList.toggle("show-data-root", show);
            if (show) {
              dataRootLink.setAttribute("aria-current", "location");
              const heading = document.getElementById("data-drive-heading");
              requestAnimationFrame(() => {
                if (location.hash !== dataRootLink.hash) return;
                if (document.activeElement === document.body || document.activeElement === dataRootLink)
                  heading.focus({ preventScroll: true });
                if (document.activeElement === heading) heading.scrollIntoView({ block: "nearest" });
              });
            } else dataRootLink.removeAttribute("aria-current");
          }
          window.addEventListener("hashchange", showDataRoot);
          showDataRoot();
          for (const table of document.querySelectorAll("table[data-summary-grid]")) {
            const rows = Array.from(table.tBodies[0].rows, row => ({
              row, text: normalize(Array.from(row.cells, cell => cell.textContent).join(" "))
            }));
            const controls = document.createElement("div");
            controls.className = "evidence-controls screen-only";
            const fields = document.createElement("div");
            fields.className = "evidence-control-fields";
            const label = document.createElement("label");
            label.textContent = "Search " + table.caption.textContent.toLowerCase();
            const search = document.createElement("input");
            search.type = "search";
            search.maxLength = 160;
            search.autocomplete = "off";
            search.setAttribute("aria-controls", table.id);
            label.append(search);
            const previous = button("Previous page");
            const next = button("Next page");
            const reset = button("Clear search");
            fields.append(label, previous, next, reset);
            const info = document.createElement("p");
            info.setAttribute("role", "status");
            info.setAttribute("aria-live", "polite");
            controls.append(fields, info);
            table.closest(".table-scroll").before(controls);
            const pageSize = 25;
            let current = 0;
            function update() {
              const terms = normalize(search.value.slice(0, 160)).split(" ").filter(Boolean);
              const matches = rows.filter(item => terms.every(term => item.text.includes(term)));
              const visible = new Set(matches.slice(current * pageSize, (current + 1) * pageSize));
              for (const item of rows) item.row.classList.toggle("evidence-excluded", !visible.has(item));
              previous.disabled = current === 0;
              next.disabled = (current + 1) * pageSize >= matches.length;
              reset.disabled = !search.value && current === 0;
              info.textContent = matches.length > 0
                ? (current * pageSize + 1) + "–" + (current * pageSize + visible.size) + " of " + matches.length +
                  " matching rows · " + rows.length + " total"
                : "No rows match this search.";
            }
            search.addEventListener("input", () => { current = 0; update(); });
            previous.addEventListener("click", () => { current--; update(); if (previous.disabled) next.focus(); });
            next.addEventListener("click", () => { current++; update(); if (next.disabled) previous.focus(); });
            reset.addEventListener("click", () => { search.value = ""; current = 0; update(); search.focus(); });
            update();
          }
        })();
        """;
}

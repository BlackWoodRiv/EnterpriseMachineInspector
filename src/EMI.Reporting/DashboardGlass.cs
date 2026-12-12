namespace EMI.Reporting;

public static partial class ReportWriter
{
    private const string DashboardGlassStyles = """
        .report-icon{display:inline-block;width:1em;height:1em;flex:none;vertical-align:-.1em;fill:none;stroke:currentColor;stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round}
        h2>.report-icon,summary>.report-icon,dt>.report-icon,.data-root-link>.report-icon{margin-inline-end:.42em}
        @media screen {
          :root{color-scheme:dark;--background:#07101e;--text:#eef6ff;--muted:#aec5d8;--accent:#a9f3da;--line:#355369;--surface:#102535}
          body{
            background-color:#06111e;
            background-image:radial-gradient(ellipse at 68% 0%,#224a97 0%,transparent 42rem),
              radial-gradient(ellipse at 17rem 24rem,#115751 0%,transparent 39rem),
              radial-gradient(ellipse at 91% 44rem,#14305e 0%,transparent 44rem),
              linear-gradient(140deg,#071322,#091826 57%,#08111e);
            font: .94rem/1.53 system-ui,sans-serif;
          }
          a{color:var(--accent)}
          :is(a,button,input,select,summary,.table-scroll):focus-visible{outline:2px solid #85f9d1;outline-offset:3px}
          .dashboard-layout{
            display:grid;grid-template-columns:clamp(18rem,24vw,22rem) minmax(0,1fr);grid-template-areas:"rail top" "rail content";align-items:start;
            grid-template-rows:auto 1fr;width:min(calc(100% - 3rem),100rem);max-width:100rem;gap:1rem 1.2rem;padding-block:1.35rem 2rem;
          }
          .report-sidebar{grid-area:rail;position:sticky;top:1.1rem;max-height:calc(100dvh - 2.2rem);overflow:auto;
            min-width:0;padding:1.1rem .88rem;border:1px solid #547593;border-radius:1.6rem;
            background:rgba(8,27,42,.73);backdrop-filter:blur(12px);
            box-shadow:inset 0 1px 0 #ffffff17,0 1rem 2.5rem #0005;
          }
          .report-sidebar,.module-index,.table-scroll{scrollbar-color:#4e8d92 #101f30;scrollbar-width:thin}
          .report-sidebar,.module-index{scrollbar-gutter:stable;overscroll-behavior:contain}
          :is(.report-sidebar,.module-index,.table-scroll)::-webkit-scrollbar{width:9px;height:9px}
          :is(.report-sidebar,.module-index,.table-scroll)::-webkit-scrollbar-track{background:#101f30;border-radius:99px}
          :is(.report-sidebar,.module-index,.table-scroll)::-webkit-scrollbar-thumb{background:#4e8d92;border:2px solid #101f30;border-radius:99px}
          :is(.report-sidebar,.module-index,.table-scroll)::-webkit-scrollbar-thumb:hover{background:#7bd3bf}
          .report-sidebar .report-icon,.workspace-heading .report-icon,.inventory-metrics dt .report-icon,
          .overview-panels h2 .report-icon,.brief-step .report-icon,.module summary>.report-icon{color:#8fddc8}
          .dashboard-layout main{grid-area:content;padding:0;min-width:0}
          .dashboard-brand{display:flex;align-items:center;gap:.7rem;padding:.1rem .2rem .95rem;text-decoration:none}
          .glass-mark{display:grid;place-items:center;flex:none;width:2.4rem;height:2.4rem;border-radius:.85rem;
            background:linear-gradient(140deg,#83f7d8,#5cbff7);color:#082135;font-size:.73rem;font-weight:900;
            box-shadow:0 .35rem 1.15rem #65e7f05c,inset 0 1px 0 #fff8}
          .dashboard-brand span:last-child{color:#eefaff;font-weight:760;letter-spacing:-.02em}
          .dashboard-brand small{display:block;color:var(--muted);font-weight:550;letter-spacing:.05em}
          .hero{grid-area:top;display:flex;align-items:center;justify-content:space-between;gap:.5rem 1rem;flex-wrap:wrap;
            border:1px solid #4f7390;padding:.85rem 1.1rem;border-radius:1.25rem;background:#112940;
            box-shadow:inset 0 1px 0 #ffffff17,0 .7rem 2rem #03162746;
          }
          .hero h1{font-size:clamp(1rem,2.4vw,1.35rem);line-height:1.22;margin:0;font-weight:700;letter-spacing:-.025em}
          .hero .eyebrow{margin:0 0 .2rem;color:#c2d7ee;font-size:.63rem;letter-spacing:.15em}
          .dashboard-menu{display:none}
          .hero-actions{display:flex;align-items:center;flex-wrap:wrap;gap:.45rem}
          .hero .classification{margin:0;font-size:.71rem;background:#152f43;color:#c5e1f3;border:1px solid #587b96;border-radius:999px}
          .skip-link{z-index:10;color:#072d30}
          .section-kicker{margin:0 0 .3rem;color:#b1f4dd;font-weight:750;font-size:.69rem;letter-spacing:.11em;text-transform:uppercase}
          h2{color:#f6fbff;font-size:clamp(1.13rem,2vw,1.45rem);letter-spacing:-.034em;margin:0 0 .52rem}
          .overview-panels{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(0,1fr);gap:1rem}
          .overview-panels>.panel{grid-column:1/-1}
          .overview-panels>.overview-lead{grid-column:1;grid-row:1}
          .overview-panels>.overview-coverage{grid-column:2;grid-row:1}
          .overview-panels>.executive-brief{grid-column:1/-1;grid-row:2}
          .overview-panels>.inventory-overview{grid-column:1/-1;grid-row:3}
          .brief-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,13rem),1fr));gap:.65rem}
          .brief-card{border:1px solid #536e88;background:#112c3e;border-radius:.9rem;padding:.7rem .8rem}
          .brief-card h3{margin:0 0 .25rem;font-size:.95rem;color:#edfaff}
          .brief-card p{margin:.25rem 0;color:#c5ddec;font-size:.82rem}
          .brief-card .brief-step{display:flex;align-items:center;gap:.45rem;color:#a8e8d7;letter-spacing:.07em;
            text-transform:uppercase;font-weight:720;font-size:.67rem;margin:0 0 .4rem}
          .brief-step .report-icon{width:1.25rem;height:1.25rem}
          .brief-card strong{display:block;color:#f2fbff;margin:.34rem 0}
          .brief-card a{font-size:.77rem;font-weight:720}
          .overview-panels .panel,.module{min-width:0;margin:0;padding:clamp(.85rem,2vw,1.22rem);border-radius:1.4rem;border:1px solid #557995;
            background:rgba(12,35,54,.67);
            box-shadow:inset 0 1px 0 #ffffff16,0 .8rem 2.1rem #020b1749;
          }
          .overview-panels > :is(.overview-lead,.overview-coverage,.inventory-overview){backdrop-filter:blur(14px)}
          .overview-panels .overview-lead{background:linear-gradient(142deg,rgba(49,87,137,.60),rgba(12,67,70,.55) 60%,rgba(9,33,45,.8));
            display:flex;flex-direction:column;justify-content:center;min-height:14rem;padding:clamp(1.1rem,3vw,2rem)}
          .overview-lead h2{font-size:clamp(1.85rem,4vw,3.35rem);line-height:1.02;letter-spacing:-.058em;margin-bottom:.6rem}
          .overview-lead .eyeline{font-size:.875rem;max-width:35ch;color:#d4e4f2;margin-bottom:.9rem}
          .overview-lead .kv{margin:0;grid-template-columns:repeat(2,minmax(0,1fr));gap:.5rem}
          .kv div,.stats div,.inventory-metrics .metric{min-width:0;padding:.52rem .68rem;border:1px solid #557691;border-radius:.8rem;background:#10293c}
          :is(.kv,.stats,.inventory-metrics) dt{color:#b4cfdf;font-size:.7rem}
          .overview-coverage .eyeline{font-size:.78rem;margin-bottom:.6rem}
          .overview-coverage .stats{grid-template-columns:repeat(4,minmax(0,1fr));gap:.37rem;margin:.5rem 0}
          .overview-coverage .stats div{padding:.37rem .44rem}
          .overview-coverage .stats dd{font-size:.97rem}
          .coverage-meter{border:none;background:none;display:grid;gap:.23rem;padding:0;margin-top:.7rem;color:#edfaff}
          .coverage-meter label{font-size:.78rem;font-weight:740}
          .coverage-meter .meta{font-size:.72rem;margin:0}
          .coverage-meter meter{width:100%;height:.65rem;max-width:none}
          meter{accent-color:#73edcd;height:.72rem;width:6rem;vertical-align:middle}
          meter::-webkit-meter-bar{background:#284459;border-radius:99px;border:0}
          meter::-webkit-meter-optimum-value{background:linear-gradient(90deg,#50a8e7,#72ebc0);border-radius:99px}
          meter::-moz-meter-bar{background:#73edcd;border-radius:99px}
          .inventory-metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,11rem),1fr));gap:.65rem;margin:.7rem 0 0}
          .inventory-metrics .metric{background:#122c41;border-color:#516e85;padding:.73rem .85rem}
          .inventory-metrics .metric:nth-child(even){background:#12313b}
          .inventory-metrics dd{color:#eafcf7;font-size:1.14rem;line-height:1.24;margin:.27rem 0 .1rem}
          .inventory-metrics dd .meta{margin-top:.22rem;font-size:.74rem;font-weight:500;line-height:1.4}
          .report-sidebar .panel{border:0;border-radius:0;padding:0;background:transparent;margin:0}
          .report-sidebar .section-index ul{display:grid;grid-template-columns:1fr;gap:.12rem;padding-bottom:.8rem}
          .section-index li a{display:flex;flex-direction:row-reverse;align-items:center;justify-content:flex-end;gap:.55rem;font-size:.85rem;text-decoration:none;border:1px solid transparent;
            border-radius:.58rem;padding:.38rem .55rem;color:#dcebf7;font-weight:620}
          .section-index li a:hover,.section-index a[aria-current]{background:#193c52;border-color:#527f97;color:#c7ffe9}
          .module-navigator{padding-top:.78rem!important;border-top:1px solid #5b7d91!important}
          .module-navigator h2{font-size:.77rem;letter-spacing:.08em;text-transform:uppercase;color:#b3cae0;margin:0 0 .45rem}
          .module-navigator .eyeline{display:none}
          .data-root-link{display:block;font-weight:730;font-size:.82rem;text-decoration:none;color:#cdffe8;
            background:#174447;border:1px solid #479889;border-radius:.65rem;padding:.46rem .52rem;margin:.45rem 0}
          .data-root-link:hover,.data-root-link[aria-current]{background:#226156;border-color:#81e7c9}
          .module-filters,.evidence-controls{background:#122a3a;border:1px solid #45677e;border-radius:.75rem}
          .module-navigator .module-filters{margin:.5rem 0;padding:.48rem}
          .module-navigator .filter-fields{grid-template-columns:minmax(0,1fr) auto;gap:.3rem}
          .module-navigator .filter-fields label{font-size:.72rem}
          .module-navigator .filter-fields label:first-child{grid-column:1/-1}
          .module-navigator .filter-fields :is(input,select,button){min-height:34px;padding:.2rem .32rem;font-size:.74rem}
          .filter-fields :is(input,select,button),.evidence-control-fields :is(input,select,button){border-color:#7394ab;background:#102332;color:#eef6ff}
          .filter-fields button:hover,.evidence-control-fields button:not(:disabled):hover{background:#1b4051}
          .evidence-control-fields button:disabled{background:#223c4d;color:#abc1cf;border-color:#547286}
          .filter-feedback,.evidence-controls p{font-size:.74rem;color:#bed3e3}
          .filter-feedback[data-empty="true"],.evidence-controls p[data-empty="true"]{color:#ffe0a2}
          .module-navigator .module-index{grid-template-columns:1fr;gap:.28rem;max-height:26rem;overflow:auto;padding:.22rem}
          .module-navigator .module-index a{min-height:38px;grid-template-columns:minmax(0,1fr) auto;gap:.26rem;
            padding:.37rem .5rem;background:#112d3e;color:#eef7ff;border-color:#42667d;border-radius:.58rem}
          .module-navigator .module-index a:hover,.module-navigator .module-index a[aria-current]{background:#18494e;border-color:#63bca7}
          .module-navigator .module-index .badge{justify-self:end;margin-inline-start:0}
          .module-label .report-icon{width:1rem;height:1rem;margin-top:.02rem}
          .module-navigator .module-index .module-label{align-items:center}
          .module-id{background:#25475f;color:#e3f2ff;font-size:.68rem}
          .module-name{font-size:.8rem}
          .badge{background:#25465c;border-color:#6b8da5;color:#e3f0fa;font-size:.72rem}
          .status-Success,.value-present{background:#193e37;border-color:#5a9a87;color:#bcffe2}
          .status-Partial,.value-limited{background:#45371f;border-color:#aa905a;color:#ffe2a1}
          .status-Failed,.status-AccessDenied,.value-denied{background:#492d3a;border-color:#a07184;color:#ffe2eb}
          .module{margin:.45rem 0;padding:0 .85rem}
          .module summary:target{background:#183c50}
          .workspace-heading{display:flex;align-items:baseline;justify-content:space-between;gap:.35rem 1rem;flex-wrap:wrap;margin:1.25rem 0 .5rem}
          .workspace-heading h2{margin:0}
          .all-modules{font-size:.8rem;font-weight:700}
          .table-scroll{background:#102334;border-color:#55758c;border-radius:.85rem}
          caption{background:#1a3b50;color:#edfbff}
          th{background:#152f43;border-color:#4b6a80;color:#e0f0fb}
          tbody tr:nth-child(even){background:#142c3d}
          tbody tr:hover{background:#1b394b}
          #adapter-summary{min-width:57rem}
          #adapter-summary :is(th,td):nth-child(2){width:23%}
          #adapter-summary :is(th,td):nth-child(3){width:7%}
          .show-module .overview-panels,.inactive-module{display:none!important}
          .show-data-root .overview-panels > :not(.data-root-panel),.show-data-root .module-workspace{display:none!important}
          .show-module .workspace-heading{margin-top:.1rem}
          footer{border:0;color:#a8bed2}
        }
        @media screen and (max-width:68rem){
          .overview-panels>.overview-lead,.overview-panels>.overview-coverage,.overview-panels>.executive-brief,.overview-panels>.inventory-overview{grid-column:1/-1;grid-row:auto}
          .overview-panels>.overview-lead{min-height:0}
        }
        @media screen and (max-width:52rem){
          .dashboard-layout{grid-template-columns:minmax(0,1fr);grid-template-areas:"top" "rail" "content";width:calc(100% - 1rem);padding-top:.5rem;gap:.65rem}
          .report-sidebar{position:static;max-height:none;overflow:visible;padding:.6rem;border-radius:1rem}
          .dashboard-brand{display:none}
          .dashboard-menu:not([hidden]){display:inline-flex}
          .dashboard-layout.menu-collapsed .report-sidebar{display:none}
          .dashboard-layout.menu-collapsed{grid-template-areas:"top" "content"}
          .hero-actions{margin-top:.25rem}
          .dashboard-menu{padding:.32rem .62rem;background:#204552;color:#e5fff7;border:1px solid #6da599;
            border-radius:999px;font:inherit;font-weight:650;font-size:.71rem}
          .dashboard-menu:hover{background:#296053}
          .report-sidebar .section-index ul{grid-template-columns:repeat(auto-fit,minmax(7.7rem,1fr));padding-bottom:.55rem}
          .section-index li a{font-size:.72rem;padding:.3rem}
          .module-navigator{padding-top:.4rem!important}
          .module-navigator .module-index{max-height:7.7rem}
          .module-navigator .module-index a{grid-template-columns:minmax(0,1fr) auto}
          .module-navigator .module-index .badge{margin-inline-start:0}
          .hero{padding:.65rem .75rem;border-radius:1rem}
          .overview-coverage .stats{grid-template-columns:repeat(auto-fit,minmax(4.5rem,1fr))}
        }
        @media print{
          .dashboard-layout{display:block;width:100%;padding:0}
          .report-sidebar{display:none}
          .dashboard-layout table{min-width:0}
          .dashboard-layout main{padding-block:0}
          .inventory-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr))}
          .dashboard-brand,.all-modules{display:none}
        }
        """;

    private const string DashboardSummaryScript = """
        (() => {
          "use strict";
          const normalize = value => value.normalize("NFKC").toLowerCase().trim().replace(/\s+/gu, " ");
          function button(label) {
            const node = document.createElement("button");
            node.type = "button";
            node.textContent = label;
            return node;
          }
          const layout = document.querySelector(".dashboard-layout");
          const menu = document.getElementById("dashboard-menu");
          const compact = matchMedia("(max-width:52rem)");
          function setMenuVisibility(open) {
            menu.setAttribute("aria-expanded", String(open));
            layout.classList.toggle("menu-collapsed", !open);
          }
          function adaptMenu() {
            if (compact.matches && layout.querySelector(".report-sidebar").contains(document.activeElement))
              menu.focus();
            setMenuVisibility(!compact.matches);
          }
          menu.hidden = false;
          compact.addEventListener("change", adaptMenu);
          menu.addEventListener("click", () => setMenuVisibility(menu.getAttribute("aria-expanded") !== "true"));
          adaptMenu();

          function restoreNavigationOnReturn() {
            if (location.hash !== "#module-navigation" || !compact.matches || !layout.classList.contains("menu-collapsed")) return;
            setMenuVisibility(true);
            const sidebar = document.getElementById("module-navigation");
            sidebar.focus({ preventScroll: true });
            sidebar.scrollIntoView({ block: "nearest" });
          }
          window.addEventListener("hashchange", restoreNavigationOnReturn);
          restoreNavigationOnReturn();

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
            for (const link of document.querySelectorAll(".section-index a")) {
              const locationHash = location.hash === "" || location.hash === "#report-main"
                ? "#overview-heading" : location.hash;
              if (locationHash !== link.hash) {
                link.removeAttribute("aria-current");
                continue;
              }
              link.setAttribute("aria-current", "location");
              // A native fragment may have been hidden when leaving a focused module/data view.
              if (location.hash !== link.hash) continue;
              const target = document.getElementById(link.hash.slice(1));
              requestAnimationFrame(() => {
                if (!target || location.hash !== link.hash) return;
                if (document.activeElement === link || document.activeElement === document.body)
                  target.focus({ preventScroll: true });
                if (document.activeElement === target) target.scrollIntoView({ block: "nearest" });
              });
            }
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
            let resetOrder = () => {};
            const filters = [];
            const related = [];
            const selects = [];
            if (table.id === "project-review") {
              const dropdown = (title, values, first = "All") => {
                const wrapper = document.createElement("label");
                wrapper.textContent = title;
                const select = document.createElement("select");
                select.setAttribute("aria-controls", table.id);
                select.add(new Option(first, ""));
                for (const value of [...new Set(values)].sort()) select.add(new Option(value, value));
                select.addEventListener("change", () => { current = 0; update(); });
                selects.push(select);
                wrapper.append(select);
                fields.append(wrapper);
                return select;
              };
              for (const item of rows) {
                item.path = item.row.cells[1].textContent;
                item.extension = item.path.split(".").pop().toLowerCase();
                item.status = item.row.cells[2].textContent;
                item.findings = Array.from(item.row.querySelectorAll("strong[data-priority]"), node => node.dataset);
                item.number = Number(item.row.cells[0].textContent);
              }
              fields.append(label);
              for (const [title, key] of [["Extension","extension"],["Assessment","status"]]) {
                const select = dropdown(title, rows.map(item => item[key]));
                filters.push(item => !select.value || item[key] === select.value);
              }
              for (const [title, key] of [["Priority","priority"],["Confidence","confidence"],["Evidence","outcome"]]) {
                const select = dropdown(title, rows.flatMap(item => item.findings.map(f => f[key])));
                related.push({key, select});
              }
              const order = dropdown("Sort by", ["Path", "Most findings", "Largest file"], "File number");
              const bytes = item => Number(item.row.cells[3].textContent) || 0;
              const sort = () => {
                rows.sort((a,b) => {
                  if (order.value === "Path") return a.path.localeCompare(b.path);
                  if (order.value === "Most findings") return b.findings.length - a.findings.length || a.number - b.number;
                  if (order.value === "Largest file") return bytes(b) - bytes(a) || a.number - b.number;
                  return a.number - b.number;
                });
                table.tBodies[0].append(...rows.map(item => item.row));
              };
              order.addEventListener("change", sort);
              resetOrder = sort;
            }
            const previous = button("Previous page");
            const next = button("Next page");
            const reset = button(table.id === "project-review" ? "Reset filters" : "Clear search");
            if (!label.parentNode) fields.append(label);
            fields.append(previous, next, reset);
            const info = document.createElement("p");
            info.setAttribute("role", "status");
            info.setAttribute("aria-live", "polite");
            controls.append(fields, info);
            table.closest(".table-scroll").before(controls);
            const pageSize = 25;
            let current = 0;
            function update() {
              const terms = normalize(search.value.slice(0, 160)).split(" ").filter(Boolean);
              const active = related.filter(f => f.select.value);
              const matches = rows.filter(item => terms.every(term => item.text.includes(term)) &&
                filters.every(test => test(item)) && (!active.length ||
                  item.findings.some(f => active.every(test => f[test.key] === test.select.value))));
              const visible = new Set(matches.slice(current * pageSize, (current + 1) * pageSize));
              for (const item of rows) item.row.classList.toggle("evidence-excluded", !visible.has(item));
              previous.disabled = current === 0;
              next.disabled = (current + 1) * pageSize >= matches.length;
              reset.disabled = !search.value && current === 0 && !selects.some(s => s.value);
              info.textContent = matches.length > 0
                ? (current * pageSize + 1) + "–" + (current * pageSize + visible.size) + " of " + matches.length +
                  " matching rows · " + rows.length + " total"
                : "No rows match this search.";
            }
            search.addEventListener("input", () => { current = 0; update(); });
            previous.addEventListener("click", () => { current--; update(); if (previous.disabled) next.focus(); });
            next.addEventListener("click", () => { current++; update(); if (next.disabled) previous.focus(); });
            reset.addEventListener("click", () => {
              search.value = "";
              for (const select of selects) select.value = "";
              resetOrder();
              current = 0;
              update();
              search.focus();
            });
            update();
          }
        })();
        """;
}

"use strict";

// Run with: node tests/ReportDashboardBrowserSmoke.cjs /path/to/synthetic/index.html
// Requires Playwright and its Chromium installation; never installs either itself.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

const ids = {
    navigation: ".module-index li",
    detail: "details.module",
    filters: "#module-filters",
    query: "#module-query",
    status: "#module-status",
    reset: "#module-reset",
    feedback: "#module-feedback",
};

const normalize = value => value.normalize("NFKC").toLowerCase().trim().replace(/\s+/gu, " ");

async function verifyCounts(page, expected, total) {
    assert.equal(await page.locator(ids.navigation + ":visible").count(), expected, "visible navigation entries");
    assert.equal(await page.locator(ids.detail + ":visible").count(), expected, "visible detail sections");
    const text = await page.locator(ids.feedback).innerText();
    assert.ok(text.startsWith(expected + " of " + total + " modules shown."), "live result count");
    if (expected === 0)
        assert.match(text, /changing or clearing/, "empty result suggests recovery");
}

async function verifyLayout(page, width, evidenceOpen = false) {
    const metrics = await page.evaluate(() => ({
        viewport: document.documentElement.clientWidth,
        document: document.documentElement.scrollWidth,
        body: document.body.scrollWidth,
        tables: Array.from(document.querySelectorAll(".table-scroll"), node => ({
            viewport: node.clientWidth,
            content: node.scrollWidth,
            handling: getComputedStyle(node).overflowX,
        })),
    }));
    assert.equal(metrics.viewport, width, "fixture uses requested viewport width");
    assert.ok(metrics.document <= width && metrics.body <= width, "no page-wide horizontal overflow at " + width);
    assert.ok(metrics.tables.length > 0, "fixture must have a real evidence table");
    assert.ok(metrics.tables.every(table => table.handling === "auto" || table.handling === "scroll"),
        "wide evidence stays in a local scroll region");
    if (width === 320 && evidenceOpen)
        assert.ok(metrics.tables.some(table => table.viewport > 0 && table.content > table.viewport),
            "open mobile evidence can scroll locally");
}

async function verifyFragment(page, expected, description, { focus = false } = {}) {
    // A keyboard activation can return before the browser commits a same-document navigation.
    await page.waitForFunction(({ hash, checkFocus }) => location.hash === hash &&
        (!checkFocus || document.activeElement?.id === hash.slice(1)),
        { hash: expected, checkFocus: focus }, { timeout: 5000 }).catch(error => {
        throw new Error(description, { cause: error });
    });
}

async function verifyNavigation(page, width) {
    if (await page.getByRole("button", { name: "Report navigation" }).isVisible()) {
        await page.getByRole("button", { name: "Report navigation" }).focus();
        await page.keyboard.press("Shift+Tab");
    } else await page.keyboard.press("Tab");
    assert.equal(await page.locator(":focus").getAttribute("class"), "skip-link", "skip link is first in keyboard order");
    await page.keyboard.press("Enter");
    await verifyFragment(page, "#report-main", "keyboard skip reaches and focuses overview", { focus: true });

    assert.equal(await page.locator(ids.detail + "[open]").count(), 0, "all disclosures start closed");
    const link = page.locator(ids.navigation + " a").first();
    const target = await link.getAttribute("href");
    assert.match(target, /^#module-\d+$/);
    const summary = page.locator("summary" + target);
    const detail = page.locator(ids.detail).filter({ has: summary });
    const body = detail.locator(".module-body");

    await link.click();
    await verifyFragment(page, target, "navigation reaches the focused module disclosure", { focus: true });
    if (await page.locator(ids.filters).isVisible()) {
        await page.waitForFunction(() => document.getElementById("report-main").classList.contains("show-module"));
        assert.equal(await page.locator(ids.detail + ":visible").count(), 1, "sidebar switches the middle workspace to one module");
        assert.equal(await link.getAttribute("aria-current"), "location");
        assert.equal(await page.locator("#overview-heading").isVisible(), false, "selected module has a focused workspace");
    }
    assert.equal(await detail.getAttribute("open"), null, "jump must not open the target");
    assert.equal(await body.isVisible(), false, "evidence remains hidden after the jump");

    await summary.click();
    assert.equal(await detail.getAttribute("open"), "", "pointer explicitly opens the native disclosure");
    assert.equal(await body.isVisible(), true, "evidence is revealed only after opening");
    const heading = (await summary.innerText()).split("·")[0].trim();
    const region = body.getByRole("region", { name: new RegExp("^Recorded observations\\s+" + heading, "u") });
    assert.equal(await region.count(), 1, "evidence scroll region is identified by its caption and module heading");
    assert.equal(await region.getAttribute("tabindex"), "0", "the named region can be reached by keyboard");
    assert.equal(await region.getByRole("table", { name: "Recorded observations" }).count(), 1,
        "table retains its native caption and role");
    await verifyLayout(page, width, true);
    await body.getByRole("link", { name: "Back to module navigation" }).click();
    await verifyFragment(page, "#module-navigation", "back link reaches the navigation panel");

    await summary.click();
    assert.equal(await detail.getAttribute("open"), null, "native disclosure can close again");
    await link.focus();
    await page.keyboard.press("Enter");
    await verifyFragment(page, target, "keyboard activates the same focused jump target", { focus: true });
    assert.equal(await detail.getAttribute("open"), null, "keyboard jump also leaves evidence closed");
    await page.keyboard.press("Enter");
    assert.equal(await detail.getAttribute("open"), "", "a second, explicit Enter opens the focused summary");
    await page.keyboard.press("Enter");
    assert.equal(await detail.getAttribute("open"), null, "keyboard can close the detail again");
}

async function verifyFilters(page) {
    const query = page.locator(ids.query);
    const status = page.locator(ids.status);
    const feedback = page.locator(ids.feedback);
    assert.equal(await feedback.getAttribute("role"), "status", "results are announced without moving focus");
    assert.equal(await feedback.getAttribute("aria-live"), "polite");

    const records = await page.locator(ids.navigation).evaluateAll(items => items.map(item => ({
        id: item.querySelector(".module-label bdi").textContent,
        label: item.querySelector(".module-label").textContent,
        status: item.dataset.status,
    })));
    assert.ok(records.length >= 2 && new Set(records.map(record => record.status)).size >= 2,
        "fixture needs at least two modules and two statuses");
    const total = records.length;
    await page.getByRole("link", { name: "Show all modules" }).click();
    await verifyFragment(page, "#module-heading", "all modules removes the selected module");
    await page.waitForFunction(() => !document.getElementById("report-main").classList.contains("show-module"));
    await verifyCounts(page, total, total);

    const term = records[0].label;
    assert.ok(term.length <= 160, "synthetic first label must fit the bounded search field");
    await query.fill(term.toUpperCase());
    await verifyCounts(page, records.filter(record => normalize(record.label).includes(normalize(term))).length, total);
    await query.fill(records[0].id);
    await verifyCounts(page, records.filter(record => normalize(record.label).includes(normalize(records[0].id))).length, total);
    await query.fill("");

    const selected = records[0].status;
    await status.selectOption(selected);
    await verifyCounts(page, records.filter(record => record.status === selected).length, total);
    for (const item of await page.locator(ids.navigation + ":visible").all())
        assert.equal(await item.getAttribute("data-status"), selected, "filter uses the exact enum value");

    const absent = "fixture-no-matching-module-z2k17";
    assert.ok(!records.some(record => normalize(record.label).includes(absent)));
    await query.focus();
    await page.keyboard.type(absent);
    await verifyCounts(page, 0, total);
    assert.equal(await query.evaluate(node => node === document.activeElement), true,
        "empty-results feedback does not steal focus from the keyboard search");
    await page.emulateMedia({ media: "print" });
    assert.equal(await page.locator(ids.detail + ":visible").count(), total, "print ignores active filters");
    assert.equal(await page.locator(ids.detail + "[open]").count(), 0, "print does not open evidence implicitly");
    assert.equal(await page.locator(ids.filters).isVisible(), false, "print omits controls");
    await page.emulateMedia({ media: "screen" });
    await verifyCounts(page, 0, total);

    const reset = page.locator(ids.reset);
    await query.focus();
    await page.keyboard.press("Tab");
    assert.equal(await status.evaluate(node => node === document.activeElement), true,
        "the exact status selector follows search in the keyboard order");
    await page.keyboard.press("Tab");
    assert.equal(await reset.evaluate(node => node === document.activeElement), true,
        "Clear filters is reachable by keyboard when no modules match");
    await page.keyboard.press("Enter");
    assert.equal(await query.inputValue(), "", "reset clears the search");
    assert.equal(await status.inputValue(), "", "reset clears exact status");
    assert.equal(await query.evaluate(node => document.activeElement === node), true, "reset returns focus to search");
    await verifyCounts(page, total, total);
    return total;
}

async function verifyLargeEvidence(page, javaScriptEnabled) {
    const detail = page.locator("details.module").filter({ has: page.locator(".evidence-controls [data-evidence-next]") }).first();
    const rows = detail.locator("tbody tr");
    const controls = detail.locator(".evidence-controls");
    const total = await rows.count();
    const status = controls.getByRole("combobox", { name: "Value status" });
    assert.ok(total > 100, "synthetic HTML must include a large evidence table");
    assert.equal(await detail.getAttribute("open"), null, "large module starts closed");
    await detail.locator("summary").click();
    assert.equal(await detail.getByRole("columnheader", { name: "Value status", exact: true }).count(), 1);
    assert.equal(await detail.getByRole("columnheader", { name: "Source and provenance", exact: true }).count(), 1);
    const denied = rows.filter({ has: page.getByText("NotAccessible", { exact: true }) });
    assert.equal(await denied.count(), 1);
    assert.match(await denied.getByRole("cell").nth(2).innerText(), /Not recorded/);
    if (!javaScriptEnabled) {
        assert.equal(await controls.isVisible(), false, "local evidence search is hidden without JS");
        assert.equal(await detail.locator("tbody tr:visible").count(), total, "all evidence remains available without JS");
        await detail.locator("summary").click();
        return;
    }

    await controls.waitFor({ state: "visible" });
    assert.equal(await detail.locator("tbody tr:visible").count(), 100, "only the first page is shown");
    const resetEvidence = controls.getByRole("button", { name: "Reset evidence view" });
    assert.equal(await resetEvidence.isDisabled(), true, "reset is inactive in the initial evidence view");
    assert.equal(await controls.getByRole("status").innerText(), "Showing 100 of " + total + " evidence rows.");
    await controls.getByRole("button", { name: "Next page" }).click();
    assert.equal(await detail.locator("tbody tr:visible").count(), total - 100, "next page replaces the first page");
    assert.match(await controls.getByRole("status").innerText(), /^Showing 101–/);
    await controls.getByRole("button", { name: "Previous page" }).click();
    assert.equal(await detail.locator("tbody tr:visible").count(), 100, "previous returns to the first page");
    const search = controls.getByRole("searchbox");
    assert.equal(await status.getAttribute("aria-controls"), await detail.getByRole("table").getAttribute("id"),
        "the exact status selector identifies its module table");
    await status.selectOption("NotAccessible");
    assert.equal(await detail.locator("tbody tr:visible").count(), 1, "the selector shows exact value status matches");
    assert.equal(await denied.isVisible(), true);
    assert.match(await controls.getByRole("status").innerText(), /^Showing 1 of 1 matching row[.] [0-9]+ rows in this module[.]$/);
    await search.fill("FIXTURE LARGE ROW 125");
    assert.equal(await detail.locator("tbody tr:visible").count(), 0, "search and value status filters combine");
    await status.selectOption("Present");
    assert.equal(await detail.locator("tbody tr:visible").count(), 1, "search checks all rows, including later pages");
    assert.match(await controls.getByRole("status").innerText(), /^Showing 1 of 1 matching row[.] [0-9]+ rows in this module[.]$/);
    await search.fill("not-a-synthetic-evidence-match");
    assert.equal(await detail.locator("tbody tr:visible").count(), 0, "no match state does not invent a row");
    assert.match(await controls.getByRole("status").innerText(), /No evidence matches/);
    await page.emulateMedia({ media: "print" });
    assert.equal(await controls.isVisible(), false, "print omits table controls");
    assert.equal(await detail.locator("tbody tr:visible").count(), total, "all rows in an opened module print");
    await page.emulateMedia({ media: "screen" });
    await resetEvidence.focus();
    await page.keyboard.press("Enter");
    assert.equal(await search.inputValue(), "", "reset clears the module's search text");
    assert.equal(await status.inputValue(), "", "reset also restores all value statuses");
    assert.equal(await search.evaluate(node => document.activeElement === node), true, "reset returns focus to local search");
    assert.equal(await resetEvidence.isDisabled(), true, "reset leaves the evidence view in its initial state");
    assert.equal(await detail.locator("tbody tr:visible").count(), 100, "reset returns to the first evidence page");
    assert.equal(await rows.count(), total, "paging and search do not remove evidence");
    await detail.locator("summary").click();
}

async function verifyPrintDisclosures(page, javaScriptEnabled) {
    const modules = page.locator(ids.detail);
    const total = await modules.count();
    assert.ok(total >= 2, "print fixture requires distinct opened and closed modules");
    const opened = modules.first();
    const closed = modules.last();
    await opened.locator("summary").click();
    assert.equal(await opened.locator(".module-body").isVisible(), true);
    assert.equal(await closed.locator(".module-body").isVisible(), false);
    const rows = await opened.locator("tbody tr").count();

    if (javaScriptEnabled) {
        await page.locator(ids.query).fill("no-print-scope-match-fixture-3701");
        await verifyCounts(page, 0, total);
    }

    await page.emulateMedia({ media: "print" });
    assert.equal(await modules.filter({ visible: true }).count(), total, "print shows all module headings");
    assert.equal(await opened.getAttribute("open"), "", "printing preserves the explicitly opened disclosure");
    assert.equal(await opened.locator(".module-body").isVisible(), true, "opened evidence is printable");
    assert.equal(await opened.locator("tbody tr:visible").count(), rows, "all opened rows are printable");
    assert.equal(await closed.getAttribute("open"), null, "printing never expands an untouched disclosure");
    assert.equal(await closed.locator(".module-body").isVisible(), false, "untouched evidence is not printed");
    await page.emulateMedia({ media: "screen" });

    if (javaScriptEnabled) {
        await verifyCounts(page, 0, total);
        await page.locator(ids.reset).click();
    }
    await opened.locator("summary").click();
}

async function verifyLargeKeyboardIndex(page) {
    const links = page.locator(ids.navigation + " a");
    assert.equal(await links.count(), 40, "keyboard fixture exercises the complete module index");
    const jump = links.last();
    const target = await jump.getAttribute("href");
    assert.match(target, /^#module-40$/);
    const summary = page.locator("summary" + target);
    const detail = page.locator(ids.detail).filter({ has: summary });
    const back = detail.getByRole("link", { name: "Back to module navigation" });
    const visiblyFocused = node => {
        const rect = node.getBoundingClientRect();
        const style = getComputedStyle(node);
        return node === document.activeElement && node.matches(":focus-visible") &&
            style.outlineStyle !== "none" && parseFloat(style.outlineWidth) > 0 &&
            rect.bottom > 0 && rect.top < innerHeight && rect.right > 0 && rect.left < innerWidth;
    };
    await page.keyboard.press("Tab");
    await jump.focus();
    assert.equal(await jump.evaluate(visiblyFocused), true,
        "the keyboard-focused module index link is on-screen with an outline");
    await page.keyboard.press("Enter");
    await page.waitForFunction(hash => document.activeElement?.id === hash.slice(1), target, { timeout: 5000 });
    assert.equal(new URL(page.url()).hash, target);
    assert.equal(await detail.getAttribute("open"), null, "jump to the last module never auto-opens it");
    assert.equal(await summary.evaluate(visiblyFocused), true,
        "keyboard navigation leaves an on-screen focus outline on the closed summary");

    await page.keyboard.press("Enter");
    assert.equal(await detail.getAttribute("open"), "", "opening after the jump is an explicit action");
    assert.equal(await summary.evaluate(node => node === document.activeElement), true,
        "opening the disclosure preserves keyboard focus on its summary");
    await page.keyboard.press("Tab");
    assert.equal(await back.evaluate(visiblyFocused), true,
        "the visible return link is the first keyboard stop inside an opened module");
    await page.keyboard.press("Enter");
    await page.waitForFunction(() => document.activeElement?.id === "module-navigation", null, { timeout: 5000 });
    assert.equal(new URL(page.url()).hash, "#module-navigation");
    await page.keyboard.press("Tab");
    assert.equal(await page.locator("#module-navigation").evaluate(node =>
        node.contains(document.activeElement) && node !== document.activeElement), true,
        "Tab after returning continues within the index");
    await summary.click();
}

// WCAG 2.2 contrast calculation for selected opaque sRGB text and control pairs.
// https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html
function contrast(first, second) {
    const luminance = rgb => rgb.slice(0, 3).map(channel => {
        const s = channel / 255;
        return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    }).reduce((sum, value, index) => sum + value * [0.2126, 0.7152, 0.0722][index], 0);
    const [brighter, darker] = [luminance(first), luminance(second)].sort((a, b) => b - a);
    return (brighter + 0.05) / (darker + 0.05);
}

async function verifyReportSections(page, javaScriptEnabled) {
    const sections = page.getByRole("navigation", { name: "Report sections" });
    async function verifySectionLink(name, targetId, descriptionId, description) {
        const link = sections.getByRole("link", { name, exact: true });
        assert.equal(await link.getAttribute("aria-describedby"), descriptionId);
        assert.equal(await page.locator("#" + descriptionId).count(), 1, "the accessible description resolves uniquely");
        assert.match(await page.locator("#" + descriptionId).innerText(), description);
        await link.focus();
        await page.keyboard.press("Enter");
        await verifyFragment(page, "#" + targetId, name + " reaches and focuses its section", { focus: true });
        assert.equal(new URL(page.url()).hash, "#" + targetId);
        assert.equal(await page.locator("#" + targetId).getAttribute("aria-describedby"), descriptionId);
    }
    await verifySectionLink("Execution coverage", "execution-coverage", "execution-coverage-scope",
        /Modules absent from this report are not counted.*unsupported evidence is not a finding/);
    await verifySectionLink("Findings availability", "findings-heading", "findings-availability-note",
        /not proof of effective settings, secret contents, or protection/);
    const brief = page.getByRole("region", { name: "Executive brief" });
    assert.match(await brief.innerText(), /3 configuration rule matches were recorded/);
    const findings = page.getByRole("region", { name: "Findings availability" });
    const rows = findings.locator("#finding-table tbody > tr");
    const filters = findings.locator("#finding-filters");
    assert.equal(await rows.count(), 3, "synthetic findings only; coverage rows are not findings");
    const evidenceLink = rows.first().getByRole("link", { name: "Module 13" });
    const moduleTarget = await evidenceLink.getAttribute("href");
    assert.ok(moduleTarget.startsWith("#module-"));
    await evidenceLink.click();
    await verifyFragment(page, moduleTarget, "findings lead to their own module evidence", { focus: true });
    assert.equal(await page.locator("summary" + moduleTarget).locator("..").getAttribute("open"), null);
    await verifySectionLink("Findings availability", "findings-heading", "findings-availability-note",
        /not proof of effective settings, secret contents, or protection/);
    if (!javaScriptEnabled) {
        assert.equal(await filters.isVisible(), false, "inert findings controls stay hidden without JS");
        assert.equal(await findings.locator("#finding-table tbody > tr:visible").count(), 3, "no-script keeps every finding");
    } else {
        const input = findings.getByRole("searchbox", { name: "Search findings" });
        const category = findings.getByRole("combobox", { name: "Finding category", exact: true });
        const evidence = findings.getByRole("combobox", { name: "Finding evidence status", exact: true });
        const count = findings.getByRole("status");
        const visible = findings.locator("#finding-table tbody > tr:visible");
        await filters.waitFor({ state: "visible" });
        assert.match(await count.innerText(), /3 of 3 findings shown/);
        await category.selectOption("Data handling");
        assert.equal(await visible.count(), 2);
        await evidence.selectOption("HashLikeNotVerified");
        assert.equal(await visible.count(), 1);
        await input.fill("T15 envelope");
        assert.equal(await visible.count(), 1);
        await input.fill("J01");
        assert.equal(await visible.count(), 0, "combined filters apply by intersection");
        assert.match(await count.innerText(), /No findings match/);
        await page.emulateMedia({ media: "print" });
        assert.equal(await visible.count(), 3, "printing includes all findings regardless of the filter");
        assert.equal(await filters.isVisible(), false);
        await page.emulateMedia({ media: "screen" });
        const reset = findings.getByRole("button", { name: "Clear finding filters" });
        await reset.focus();
        await page.keyboard.press("Enter");
        assert.equal(await visible.count(), 3);
        assert.equal(await input.evaluate(node => node === document.activeElement), true);
    }
    assert.equal(await page.locator(ids.detail + "[open]").count(), 0,
        "moving between report sections does not open module details");
}

async function verifyContrast(page) {
    const screen = [".hero .eyebrow", ".classification", ".module-index .module-name",
        ".module-index .module-id", ".module-index .status-Success", ".module-index .status-Failed",
        ".module-index .status-AccessDenied", "#module-query", "#module-status", "#module-reset", "#module-feedback"];
    const print = [".hero .eyebrow", ".classification", ".stats dt", ".module summary .badge", "footer"];
    async function read(selectors) {
        return page.evaluate(names => names.map(selector => {
            const node = document.querySelector(selector);
            const rgb = value => {
                if (!/^rgba?\([0-9.,\s]+\)$/.test(value))
                    throw new Error("Expected an sRGB color in contrast fixture for " + selector);
                return value.slice(value.indexOf("(") + 1, -1).split(",").map(Number);
            };
            if (!node || !node.getClientRects().length)
                throw new Error("Missing visible contrast fixture for " + selector);
            const style = getComputedStyle(node);
            let surface;
            for (let ancestor = node; ancestor; ancestor = ancestor.parentElement) {
                const background = getComputedStyle(ancestor);
                if (background.backgroundImage !== "none" || Number(background.opacity) !== 1)
                    throw new Error("Expected a solid contrast fixture for " + selector);
                const candidate = rgb(background.backgroundColor);
                if (candidate[3] === undefined || candidate[3] === 1) {
                    surface = candidate;
                    break;
                }
                if (candidate[3] !== 0)
                    throw new Error("Expected a fully opaque or transparent backing color for " + selector);
            }
            const foreground = rgb(style.color);
            if (!surface || (foreground[3] !== undefined && foreground[3] !== 1))
                throw new Error("Expected opaque text and backing colors for " + selector);
            const border = selector.startsWith("#module-") && ["INPUT", "SELECT", "BUTTON"].includes(node.tagName)
                ? rgb(style.borderTopColor) : null;
            return { selector, foreground, surface, border };
        }), selectors);
    }
    for (const scheme of ["light", "dark", "print"]) {
        await page.emulateMedia(scheme === "print"
            ? { media: "print", colorScheme: "light" } : { media: "screen", colorScheme: scheme });
        for (const sample of await read(scheme === "print" ? print : screen)) {
            const ratio = contrast(sample.foreground, sample.surface);
            assert.ok(ratio >= 4.5, scheme + " text contrast for " + sample.selector + ": " + ratio.toFixed(2));
            if (sample.border) {
                const borderRatio = contrast(sample.border, sample.surface);
                assert.ok(borderRatio >= 3, scheme + " control edge contrast for " + sample.selector +
                    ": " + borderRatio.toFixed(2));
            }
        }
    }
    await page.emulateMedia({ media: "screen", colorScheme: "light" });
}

async function verifyMachineInventory(page, javaScriptEnabled) {
    const files = page.locator("#module-navigation").getByRole("link", { name: "19 Files & folders" });
    await files.click();
    await verifyFragment(page, "#data-drive-heading", "data root inventory opens from module sidebar", { focus: true });
    const data = page.getByRole("table", { name: "Coverage by selected data root" });
    assert.match(await data.innerText(), /321\s+27/);
    if (javaScriptEnabled) {
        await page.waitForFunction(() => document.getElementById("report-main").classList.contains("show-data-root"));
        assert.equal(await files.getAttribute("aria-current"), "location");
        assert.equal(await page.locator("#storage-overview").isVisible(), false, "file inventory has its own focused view");
    }
    await page.getByRole("navigation", { name: "Report sections" }).getByRole("link", { name: "Scan overview" }).click();
    await verifyFragment(page, "#overview-heading", "overview is restored after leaving the data panel");
    await page.waitForFunction(() => !document.getElementById("report-main").classList.contains("show-data-root"));
    const overview = page.getByRole("region", { name: "Machine inventory" });
    assert.match(await overview.innerText(), /EMI Fixture CPU <synthetic>/);
    assert.match(await overview.innerText(), /32 GiB/);
    assert.match(await overview.innerText(), /Cores: 8 · Logical: 16/);
    const storage = page.getByRole("table", { name: "Drive inventory" });
    assert.match(await storage.getByRole("row").nth(1).innerText(), /512 GiB\s+384 GiB\s+128 GiB\s+75% used/);
    assert.equal(await storage.getByRole("meter").count(), 1, "incomplete and list-only drives have no usage meter");
    const address = page.getByRole("table", { name: "Network interfaces and addresses" });
    assert.equal(await address.locator("tbody tr").count(), 30);
    const visible = address.locator("tbody tr:visible");
    if (javaScriptEnabled) {
        const network = page.getByRole("region", { name: "Network interfaces & IP" });
        await network.getByRole("searchbox", { name: "Search network interfaces and addresses" }).waitFor();
        assert.equal(await visible.count(), 25);
        await network.locator(".evidence-controls").last().getByRole("button", { name: "Next page" }).click();
        assert.equal(await visible.count(), 5);
        const search = network.getByRole("searchbox", { name: "Search network interfaces and addresses" });
        await search.fill("Fixture 192.0.2.28");
        assert.equal(await visible.count(), 1, "multi-term search reaches matching rows across all pages");
        assert.match(await visible.first().innerText(), /192[.]0[.]2[.]28.*Ethernet.*Up/s,
            "the address is joined with its own interface metadata");
        await search.fill("Fixture disconnected");
        assert.equal(await visible.count(), 1);
        assert.match(await visible.first().innerText(), /No address recorded/);
        await page.emulateMedia({ media: "print" });
        assert.equal(await visible.count(), 30, "print includes all address rows");
        await page.emulateMedia({ media: "screen" });
        await network.locator(".evidence-controls").last().getByRole("button", { name: "Clear search" }).click();
    } else {
        assert.equal(await visible.count(), 30, "all rows remain accessible without JavaScript");
    }
}

async function verifyMixedDirection(page, width) {
    const detail = page.locator(ids.detail).first();
    await detail.locator("summary").click();
    const row = detail.locator("tbody tr").filter({ hasText: "fixtureBidiText" });
    assert.equal(await row.count(), 1);
    const value = row.getByRole("cell").nth(2).locator('bdi[dir="auto"]');
    assert.equal(await value.textContent(), "گزارش آزمایشی " + "A".repeat(360) + " v10.0 پایان",
        "mixed Persian/Latin values retain the entire original logical ordering");
    assert.equal(await value.evaluate(node => getComputedStyle(node).direction), "rtl",
        "the value adopts its own direction without changing English table headers");
    const table = detail.getByRole("table", { name: "Recorded observations" });
    assert.equal(await table.getByRole("columnheader", { name: "Value", exact: true }).evaluate(node =>
        getComputedStyle(node).direction), "ltr");
    await verifyLayout(page, width, true);
    await detail.locator("summary").click();
}

async function testContext(browser, fixture, width, javaScriptEnabled) {
    const context = await browser.newContext({
        offline: true,
        javaScriptEnabled,
        viewport: { width, height: 900 },
    });
    try {
        const unexpectedRequests = [];
        const consoleErrors = [];
        const pageErrors = [];
        await context.route(/^https?:\/\//i, route => route.abort());
        context.on("request", request => {
            if (request.url() !== fixture.href)
                unexpectedRequests.push(new URL(request.url()).protocol);
        });
        if (javaScriptEnabled) {
            await context.addInitScript(() => {
                window.emiCspViolationDirectives = [];
                window.addEventListener("securitypolicyviolation", event => {
                    window.emiCspViolationDirectives.push(event.effectiveDirective);
                });
            });
        }
        const page = await context.newPage();
        page.on("console", event => { if (event.type() === "error") consoleErrors.push(event.text()); });
        page.on("pageerror", error => pageErrors.push(error.message));
        await page.goto(fixture.href, { waitUntil: "load" });
        await page.locator("h1").waitFor();
        assert.equal(await page.locator(ids.detail + "[open]").count(), 0,
            "all module disclosures start closed on the initial render");
        await verifyLayout(page, width);
        const icons = page.locator(".module-index .report-icon");
        assert.equal(await icons.count(), await page.locator(ids.navigation).count(), "each module has a local icon");
        assert.equal(await page.locator(".section-index .report-icon").count(),
            await page.locator(".section-index a").count(), "each report section link has an icon");
        assert.equal(await icons.first().getAttribute("aria-hidden"), "true");
        let count;
        if (javaScriptEnabled && width <= 832) {
            const menu = page.getByRole("button", { name: "Report navigation" });
            await menu.waitFor();
            assert.equal(await menu.getAttribute("aria-expanded"), "false", "narrow reports start with navigation collapsed");
            assert.equal(await page.locator("#report-sidebar").isVisible(), false);
            await menu.click();
            assert.equal(await menu.getAttribute("aria-expanded"), "true");
            assert.equal(await page.locator("#report-sidebar").isVisible(), true);
            await menu.click();
            assert.equal(await page.locator("#report-sidebar").isVisible(), false);
            await menu.click();
            await page.keyboard.press("Home");
        }
        if (javaScriptEnabled) {
            await page.locator(ids.filters).waitFor({ state: "visible" });
            await verifyNavigation(page, width);
            count = await verifyFilters(page);
            assert.deepEqual(await page.evaluate(() => window.emiCspViolationDirectives), [], "CSP violations");
        } else {
            assert.equal(await page.locator(ids.filters).isVisible(), false, "inert filters stay hidden without JS");
            count = await page.locator(ids.detail).count();
            assert.ok(count >= 2, "no-JS fixture uses at least two modules");
            assert.equal(await page.locator(ids.detail + ":visible").count(), count, "all evidence remains available");
            assert.equal(await page.locator(ids.navigation + ":visible").count(), count, "all navigation remains available");
            await verifyNavigation(page, width);
        }
        await verifyLargeEvidence(page, javaScriptEnabled);
        await verifyPrintDisclosures(page, javaScriptEnabled);
        await verifyLargeKeyboardIndex(page);
        await verifyReportSections(page, javaScriptEnabled);
        await verifyMixedDirection(page, width);
        await verifyMachineInventory(page, javaScriptEnabled);
        if (width === 1280 && javaScriptEnabled)
            await verifyContrast(page);
        assert.deepEqual(unexpectedRequests, [], "only the supplied local fixture may be requested");
        assert.deepEqual(consoleErrors, [], "browser console errors, including CSP");
        assert.deepEqual(pageErrors, [], "uncaught page exceptions");
        return count;
    } finally {
        await context.close();
    }
}

async function main() {
    assert.equal(process.argv.length, 3,
        "Usage: node tests/ReportDashboardBrowserSmoke.cjs /path/to/synthetic/index.html");
    const supplied = path.resolve(process.argv[2]);
    assert.ok(fs.statSync(supplied).isFile(), "fixture must be a supplied local file");
    const fixture = pathToFileURL(supplied);
    const { chromium } = require("playwright");
    const browser = await chromium.launch();
    try {
        const desktop = await testContext(browser, fixture, 1280, true);
        const mobile = await testContext(browser, fixture, 320, true);
        const noScript = await testContext(browser, fixture, 320, false);
        assert.equal(desktop, mobile, "viewport does not change module coverage");
        assert.equal(desktop, noScript, "JavaScript is not required for module coverage");
        console.log("Dashboard smoke passed: desktop/mobile layout, navigation, module and evidence filters, no-script, print, offline CSP.");
    } finally {
        await browser.close();
    }
}

main().catch(error => {
    console.error(error.stack || error.message);
    process.exitCode = 1;
});

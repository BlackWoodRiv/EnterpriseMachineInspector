"use strict";
// Generate input with EMI.Tests --emit-review-html.
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const { pathToFileURL } = require("node:url");

(async () => {
    const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined });
    try {
        const page = await browser.newPage();
        const errors = [];
        page.on("pageerror", e => errors.push(e.message));
        await page.goto(pathToFileURL(process.argv[2]).href);
        const select = page.locator('select[aria-controls="project-review"]');
        const rows = page.locator("#project-review tbody tr:not(.evidence-excluded)");
        assert.equal(await select.count(), 6);
        assert.equal(await rows.count(), 3);
        await select.nth(2).selectOption("High");
        assert.equal(await rows.count(), 1);
        await select.nth(4).selectOption("Commented");
        assert.equal(await rows.count(), 0, "One finding must satisfy both predicates.");
        await select.nth(2).selectOption("");
        assert.equal(await rows.count(), 1);
        await select.nth(4).selectOption("");
        await select.nth(5).selectOption("Largest file");
        assert.match(await rows.first().innerText(), /app.config/);
        await select.nth(0).selectOption("txt");
        assert.equal(await rows.count(), 1);
        await select.nth(0).evaluate(s => s.closest(".evidence-controls").querySelector("button:last-of-type").click());
        assert.equal(await rows.count(), 3);
        assert.match(await rows.first().textContent(), /settings.json/);
        assert.deepEqual(errors, []);
        console.log("Project review filters, joint evidence, ordering and reset passed.");
    } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });

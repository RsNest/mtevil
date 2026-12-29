/*
 * Local visual checks, independent of the product dependencies. Use Node 22+,
 * playwright and axe-core. Install sharp for previews, pixelmatch and pngjs for
 * comparisons, pngjs and jsqr for actions. Set NODE_PATH for an external npm directory, CHROMIUM_PATH for
 * system Chromium and PYTHON for a specific Python 3 interpreter.
 *
 * node scripts/panel_browser.cjs OUTPUT [--preview] [--baseline REFERENCE] [--case normal]
 * node scripts/panel_browser.cjs OUTPUT --preview-only
 * node scripts/panel_browser.cjs --actions
 * Use the same Chromium version, OS and fonts for both runs.
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const { createInterface } = require("node:readline");
const { parseArgs } = require("node:util");
const { pathToFileURL } = require("node:url");

const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
        preview: { type: "boolean" }, "preview-only": { type: "boolean" },
        baseline: { type: "string" }, case: { type: "string" }, actions: { type: "boolean" }
    }
});
const statuses = new Map([
    ["normal", "Выходы доступны"], ["direct", "Есть связь с Telegram"],
    ["empty", "Прокси запущен"], ["error", "Прокси остановлен"],
    ["stale", "Данные устарели"], ["long", "Выходы доступны"], ["200", "Выходы доступны"]
]);
const cases = [...statuses.keys()];
const widths = [360, 768, 1440];
const themes = ["dark", "light"];
const filename = (scenario, theme, width) => [scenario, theme, width].join("-") + ".png";

async function previews(out) {
    const sharp = require("sharp");
    for (const width of widths) {
        const columns = width === 360 ? 7 : width === 768 ? 4 : 3;
        const tile = Math.floor(1680 / columns);
        for (const theme of themes) {
            const images = [];
            let top = 0;
            for (let j = 0; j < cases.length; j += columns) {
                let height = 0;
                for (const [index, scenario] of cases.slice(j, j + columns).entries()) {
                    const left = index * tile;
                    const source = path.join(out, filename(scenario, theme, width));
                    const { data, info } = await sharp(source).resize(tile - 8).png().toBuffer({ resolveWithObject: true });
                    const label = '<svg width="228" height="28"><text fill="white" x="6" y="20" font-size="16">' +
                        scenario + ' · ' + theme + ' · ' + width + '</text></svg>';
                    images.push({ input: Buffer.from(label), left, top }, { input: data, left, top: top + 28 });
                    height = Math.max(height, info.height);
                }
                top += height + 36;
            }
            const create = { width: tile * columns, height: top, channels: 3, background: "#424854" };
            await sharp({ create }).composite(images).png().toFile(path.join(out, "preview-" + theme + "-" + width + ".png"));
        }
    }
}

async function compare(file, data, out, baseline) {
    const { PNG } = require("pngjs");
    const { default: pixelmatch } = await import(pathToFileURL(require.resolve("pixelmatch")));
    const ref = path.join(baseline, file);
    if (!fs.existsSync(ref)) return "missing baseline";
    const original = PNG.sync.read(fs.readFileSync(ref));
    const actual = PNG.sync.read(data);
    const { width, height } = original;
    if (width !== actual.width || height !== actual.height) {
        return "size changed: " + width + "x" + height + " -> " + actual.width + "x" + actual.height;
    }
    const diff = new PNG({ width, height });
    const pixels = pixelmatch(original.data, actual.data, diff.data, width, height, { threshold: 0.1 });
    if (pixels) {
        fs.writeFileSync(path.join(out, "diff-" + file), PNG.sync.write(diff));
        return pixels + " changed pixels";
    }
    return null;
}

// Exercise the real controls after capturing the untouched overview. Distinct
// first points catch a range button that changes its label but not its data.
async function checkRanges(page, errors) {
    const graph = page.locator("#graph");
    const reading = page.locator("#reading");
    const starts = new Set();
    for (const range of [60, 1440, 30]) {
        const button = page.locator('#ranges [data-range="' + range + '"]');
        await button.press("Enter");
        if (await button.getAttribute("aria-pressed") !== "true") errors.push("Inactive range " + range);
        await graph.press("Home");
        const first = await reading.innerText();
        await graph.press("End");
        const last = await reading.innerText();
        if (!first || !last || first === last) errors.push("Unreadable chart range " + range);
        starts.add(first);
    }
    if (starts.size !== 3) errors.push("Repeated chart range");
}

// Product target for phone controls, separate from axe's WCAG checks. Measure
// after the screenshot because the sort buttons can be below the fold.
async function checkMobileTargets(page, errors, users) {
    const failures = await page.evaluate(hasUsers => {
        const issues = [];
        for (const selector of ["html", "#ranges", "#labels"]) {
            const group = document.querySelector(selector);
            if (group.scrollWidth > group.clientWidth) issues.push("horizontal scroll " + selector);
        }
        const selectors = [".edit", ...[60, 1440, 30].map(n => '#ranges [data-range="' + n + '"]')];
        if (hasUsers) selectors.push(...["rate", "day", "month"].map(key => '#labels [data-sort="' + key + '"]'));
        for (const selector of selectors) {
            const button = document.querySelector(selector);
            if (!button?.getClientRects().length) {
                issues.push("missing mobile target " + selector);
                continue;
            }
            button.scrollIntoView({ block: "center", behavior: "instant" });
            const box = button.getBoundingClientRect();
            if (box.width < 44 || box.height < 44) {
                issues.push("small target " + selector + " " + box.width + "x" + box.height);
            }
            const overlap = Array.from(button.parentElement.querySelectorAll("button")).some(other => {
                const r = other.getBoundingClientRect();
                return other !== button && r.left < box.right && r.right > box.left &&
                    r.y < box.bottom && r.bottom > box.y;
            });
            const x = box.left + box.width / 2, y = box.y + box.height / 2;
            const points = [[x, y], [box.left + 1, y], [box.right - 1, y],
                [x, box.y + 1], [x, box.bottom - 1]];
            if (overlap || points.some(([px, py]) => !button.contains(document.elementFromPoint(px, py)))) {
                issues.push("obstructed target " + selector);
            }
        }
        return issues;
    }, users > 0);
    errors.push(...failures);
}

async function withPage(browser, fixture, theme, width, test) {
    const ctx = await browser.newContext({
        viewport: { width, height: 900 }, locale: "ru-RU", timezoneId: "UTC", colorScheme: theme,
        reducedMotion: "reduce", deviceScaleFactor: 1, serviceWorkers: "block"
    });
    const errors = [];
    try {
        const { origin, now, name, value, csrf } = fixture;
        await ctx.route("**/*", route => {
            if (new URL(route.request().url()).origin === origin) return route.continue();
            errors.push("unexpected external request");
            return route.abort();
        });
        const page = await ctx.newPage();
        page.setDefaultTimeout(8000);
        page.on("pageerror", () => errors.push("unhandled page error"));
        page.on("response", r => { if (!r.ok()) errors.push("HTTP " + r.status()); });
        await page.clock.setFixedTime(new Date(now));
        if (value) {
            await ctx.addCookies([{ url: origin, name, value, httpOnly: true, sameSite: "Strict" }]);
            await page.addInitScript(({ origin, theme, csrf }) => {
                if (location.origin !== origin) return;
                localStorage.setItem("mtevil-theme", theme);
                sessionStorage.setItem("mtevil-csrf", csrf);
            }, { origin, theme, csrf });
        }
        return await test(page, errors);
    } finally {
        await ctx.close();
    }
}

async function capture(page, errors, fixture, scenario, theme, width, out) {
    const file = filename(scenario, theme, width);
    const result = { file, errors };
    let stage = "load dashboard";
    try {
        const { origin, users, routes } = fixture;
        await page.goto(origin);
        await page.locator("#dash:not([hidden])").waitFor();
        stage = "measure layout";
        const layout = await page.evaluate(async () => {
            await document.fonts.ready;
            await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
            const targets = document.querySelectorAll("html,body,header,main,#people,#nodes,#users,.row,.node");
            const overflows = Array.from(targets).filter(el => el.scrollWidth > el.clientWidth + 1)
                .map(el => el.id || el.className || el.tagName);
            const graph = document.querySelector("#graph");
            const painted = graph.width && graph.height && graph.getContext("2d")
                .getImageData(0, 0, graph.width, graph.height).data.some(channel => channel !== 0);
            return {
                theme: document.documentElement.dataset.theme,
                font: Array.from(document.fonts).some(f => f.status === "loaded"),
                overflows: [...new Set(overflows)],
                painted, users: Number(document.querySelector("#total").textContent),
                rows: document.querySelectorAll("#users .row").length,
                routes: document.querySelectorAll("#nodes .node").length,
                status: document.querySelector("#health").textContent.trim()
            };
        });
        Object.assign(result, layout);
        if (!layout.font) errors.push("web font missing");
        if (layout.theme !== theme) errors.push("incorrect theme");
        if (layout.status !== statuses.get(scenario)) errors.push("incorrect health status");
        if (layout.users !== users || layout.routes !== routes) errors.push("fixture counts differ");
        if (layout.rows !== Math.min(users, 20)) errors.push("incorrect first page of users");
        if (users && scenario !== "stale" && !layout.painted) errors.push("empty traffic graph");
        if (layout.overflows.length) errors.push("overflow: " + layout.overflows.join(", "));
        stage = "capture screenshot";
        const data = await page.screenshot({ fullPage: true, animations: "disabled", path: path.join(out, file) });
        if (values.baseline) {
            stage = "compare baseline";
            const diff = await compare(file, data, out, values.baseline);
            if (diff) errors.push(diff);
        }

        // Evaluate the local test library in the inspector, without changing CSP.
        stage = "accessibility";
        await page.evaluate(require("axe-core").source);
        const accessibility = await page.evaluate(async () => {
            const tags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
            const results = await axe.run(document, { runOnly: { type: "tag", values: tags } });
            return {
                violations: results.violations.map(({ id, nodes }) => ({
                    id, nodes: nodes.map(n => ({ target: n.target, reason: n.failureSummary }))
                })),
                manual: results.incomplete.map(item => item.id)
            };
        });
        Object.assign(result, accessibility);
        for (const rule of accessibility.violations) errors.push("axe: " + rule.id);
        if (width === 360) {
            stage = "mobile targets";
            await checkMobileTargets(page, errors, users);
        }
        if (scenario === "normal") {
            stage = "chart ranges";
            await checkRanges(page, errors);
        }
    } catch (e) {
        // A Playwright error can include the page URL or DOM values.
        errors.push(stage + (e?.name === "TimeoutError" ? " timed out" : " failed"));
    }
    return result;
}

async function withFixture(scenario, test) {
    const child = spawn(process.env.PYTHON || "python3", [
        "-B", path.join(__dirname, "panel_browser_server.py"), scenario
    ], { stdio: ["pipe", "pipe", "inherit"] });
    await once(child, "spawn");
    const deadline = AbortSignal.timeout(10000);
    const lines = createInterface({ input: child.stdout, signal: deadline });
    try {
        const { value, done } = await lines[Symbol.asyncIterator]().next();
        if (deadline.aborted) throw new Error("Fixture startup timed out for " + scenario);
        if (done) throw new Error("Fixture server failed to start for " + scenario);
        let fixture;
        try {
            fixture = JSON.parse(value);
            if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(fixture.origin)) throw new Error();
        } catch {
            // JSON parser diagnostics may include the private session details.
            throw new Error("Invalid fixture startup data for " + scenario);
        }
        return await test(fixture);
    } finally {
        lines.close();
        child.stdin.end();
        // A stuck fixture must not hold Node open after a failed check.
        const stop = setTimeout(() => child.kill("SIGKILL"), 2000);
        stop.unref();
        child.once("close", () => clearTimeout(stop));
    }
}

async function run(browser, out) {
    const results = [];
    for (const scenario of values.case ? [values.case] : cases) {
        await withFixture(scenario, async fixture => {
            for (const theme of themes) {
                for (const width of widths) {
                    const result = await withPage(browser, fixture, theme, width,
                        (page, errors) => capture(page, errors, fixture, scenario, theme, width, out));
                    results.push(result);
                    console.log(result.file, result.errors.join(", ") || "OK");
                }
            }
        });
    }
    return results;
}

async function main() {
    if (values.actions) {
        if (positionals.length || Object.keys(values).length !== 1) throw new Error("Run --actions separately");
    } else if (positionals.length !== 1) throw new Error("Supply one output directory");
    const out = values.actions ? null : path.resolve(positionals[0]);
    if (values.case && (!cases.includes(values.case) || values.preview || values["preview-only"])) {
        throw new Error("--case accepts one scenario without previews: " + cases.join(", "));
    }
    if (values["preview-only"]) return previews(out);
    if (out) fs.mkdirSync(out, { recursive: true });
    if (values.baseline && fs.realpathSync(out) === fs.realpathSync(values.baseline)) {
        throw new Error("Keep the reference screenshots separate from the output");
    }
    const browser = await require("playwright").chromium.launch({
        executablePath: process.env.CHROMIUM_PATH,
        args: ["--disable-background-networking", "--host-resolver-rules=EXCLUDE 127.0.0.1, MAP * ~NOTFOUND"]
    });
    try {
        if (values.actions) {
            const actions = require("./panel_browser_actions.cjs");
            const connections = require("./panel_browser_connections.cjs");
            for (const width of [360, 1440]) {
                await withFixture("actions", fixture => withPage(browser, fixture, "dark", width,
                    (page, errors) => actions(page, errors, fixture, width)));
                await withFixture("actions", fixture => withPage(browser, fixture, "dark", width,
                    (page, errors) => connections(page, errors, fixture, width)));
                console.log("Actions and access " + width + " OK");
            }
            return;
        }
        const results = await run(browser, out);
        const report = { chromium: browser.version(), axe: require("axe-core").version, results };
        fs.writeFileSync(path.join(out, "report.json"), JSON.stringify(report, null, 2) + "\n");
        const failed = results.filter(r => r.errors.length);
        if (failed.length) process.exitCode = 1;
        console.log(results.length + " checks, " + failed.length + " failed");
        if (values.preview && results.every(r => r.status)) await previews(out);
    } finally {
        await browser.close();
    }
}

main().catch(e => { console.error(e.message); process.exitCode = 1; });

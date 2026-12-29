/* node scripts/panel_browser_login.cjs OUTPUT
 * Offline Playwright and axe checks with in-memory HTTPS responses. No installed server.
 * Only synthetic profiles and empty password fields are captured. Never print raw browser or request data.
 */
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require("playwright");
const axe = require("axe-core");
const assets = path.resolve(__dirname, "../deploy/panel_assets");
const types = { html: "text/html", css: "text/css", js: "text/javascript", woff2: "font/woff2" };
const origin = "https://panel.example.org:8443";
const local = "http://127.0.0.1:8787";
const output = process.argv[2];
const credentials = { login: "operator", password: "example-".repeat(4), code: "012345" };
const nextPassword = "another-fixture".repeat(2);
const secret = "ABCD".repeat(8);
const uri = "otpauth://totp/mtevil:operator?secret=" + secret + "&issuer=mtevil";
const state = {
    role: "edge", running: true, revision: "sample", ts_unix_ms: 10000, active_sessions: 3,
    egress_nodes: [{ node: 1, name: "test-node", breaker: "closed", probe_result: "positive_ack", checked_unix_ms: 1000 }],
    users: [{ name: "test-user", active: 3, weight: 1 }], events: ["test-event"]
};
let stage = "browser startup";
function check(name) { stage = name; }

async function checkRefresh(page, refresh) {
    const users = Array.from({length:45}, (_, i) => ({
        name: "test-" + String(i).padStart(2, "0"), primary:false, active:1, weight:1
    }));
    const next = page.locator("#pager button").last();
    const back = page.locator("#pager button").first();
    const query = page.locator("#query");
    const focused = locator => locator.evaluate(n => n === document.activeElement);
    const first = page.locator("#users .row").first();
    await refresh({users});
    check("keep pager focus during polling");
    await next.focus();
    await refresh({users});
    assert(await focused(next));
    check("keyboard page changes and filtering");
    for (const [control, name] of [[next,"test-20"], [next,"test-40"], [back,"test-20"]]) {
        await control.press("Enter");
        assert(await focused(first) && await first.getAttribute("data-user") === name + "/false");
    }
    await query.fill("test-03");
    assert(await focused(query) && !await next.count());
    await query.clear();
    assert(await focused(query) && await back.isDisabled());
    check("pager loses a page, then disappears");
    await next.press("Enter");
    await next.focus();
    await refresh({users:users.slice(0, 40)});
    assert(await next.isDisabled() && await focused(back));
    await refresh({users:users.slice(0, 10)});
    assert(!await next.count() && await focused(first));
    check("no remaining rows or hidden user list");
    await refresh({users});
    await next.focus();
    await refresh({users:[]});
    assert(await focused(query));
    await refresh({users});
    await next.focus();
    await refresh({role:"egress", users:[]});
    assert(!await page.locator("#people").isVisible() && await focused(page.locator("#main")));
    await refresh({users});

    check("unchanged status stays quiet");
    await page.evaluate(() => {
        window.healthChanges = 0;
        const observer = new MutationObserver(() => window.healthChanges++);
        observer.observe(document.querySelector("#health"), {childList:true, characterData:true, subtree:true});
        window.stopWatchingHealth = () => observer.disconnect();
    });
    await refresh({});
    assert.equal(await page.evaluate(() => window.healthChanges), 0);
    check("announce status once and update advice on role change");
    const failed = {egress_nodes:[{...state.egress_nodes[0], probe_result:"transport_failure"}]};
    await refresh(failed);
    assert.equal(await page.locator("#health").innerText(), "Выходы недоступны");
    assert((await page.locator("#advice").innerText()).includes("администратору"));
    await refresh(failed, "operator");
    assert((await page.locator("#advice").innerText()).includes("Проверить"));
    assert.equal(await page.evaluate(() => { window.stopWatchingHealth(); return window.healthChanges; }), 1);
    await refresh({});
}

async function run(browser, width, theme) {
    check("setup");
    const page = await browser.newPage({ viewport: { width, height: width < 500 ? 780 : 900 },
        colorScheme: theme, locale: "ru-RU", reducedMotion: "reduce", serviceWorkers: "block" });
    page.setDefaultTimeout(8000);
    const errors = [];
    let status = 200, role = "viewer", signedIn = false, logins = 0, polls = 0, actions = 0, enrolls = 0;
    let mode = "password", rejectChange = false, expectedOrigin = origin;
    let snapshot = state, stamp = 0;
    const changes = [];
    const owner = () => ({ id: 1, role, login: role === "admin" ? "marina" : "test-owner-" + "x".repeat(53),
        enabled: true, ready: true, version: 3 });
    const accounts = [
        { id: 2, login: "nikita", role: "operator", enabled: true, ready: true, version: 4 },
        { id: 3, login: "vera", role: "viewer", enabled: true, ready: false, version: 2 },
        { id: 4, login: "andrey", role: "viewer", enabled: false, ready: true, version: 7 }
    ];
    try {
        await page.addInitScript(theme => {
            if (location.protocol.startsWith("http")) localStorage.setItem("mtevil-theme", theme);
        }, theme);
        page.on("pageerror", () => errors.push("page"));
        await page.context().route("**/*", async route => {
            const req = route.request(), url = new URL(req.url()), api = url.pathname;
            const respond = (json, status = 200) => route.fulfill({ json, status });
            try {
                assert(url.origin === expectedOrigin && !url.search && !url.hash);
                if (!api.startsWith("/api/")) {
                    const filename = api === "/" ? "index.html" : api.slice(1);
                    const ext = path.extname(filename).slice(1);
                    assert(path.basename(filename) === filename && Object.hasOwn(types, ext));
                    return route.fulfill({ body: fs.readFileSync(path.join(assets, filename)),
                        contentType: types[ext] + (ext === "woff2" ? "" : "; charset=utf-8"),
                        headers: { "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; form-action 'none'" } });
                }
                const headers = req.headers();
                assert(headers["x-mtevil-request"] === "panel");
                if (api === "/api/auth") {
                    assert(req.method() === "GET" && url.origin === origin);
                    return respond({ mode });
                }
                if (req.method() === "POST") {
                    assert(headers.origin === url.origin && headers["content-type"] === "application/json");
                }
                if (api === "/api/session") {
                    assert(mode === "link" && !signedIn && req.method() === "POST");
                    assert.deepEqual(req.postDataJSON(), { token: "fixture" });
                    signedIn = true;
                    return respond({ csrf: "fixture" });
                }
                if (api === "/api/enroll" || api === "/api/login") {
                    assert(mode === "password" && url.origin === origin && req.method() === "POST");
                    const input = req.postDataJSON();
                    if (api === "/api/enroll") {
                        assert.deepEqual(input, { login: credentials.login, password: credentials.password });
                        enrolls++;
                        return respond({ secret, uri });
                    }
                    assert.deepEqual(input, credentials);
                    logins++;
                    if (status !== 200) return respond({ error: "private-backend-message" }, status);
                    signedIn = true;
                    return respond({ csrf: "fixture" });
                }
                if (api === "/api/state") {
                    assert(req.method() === "GET");
                    polls++;
                    if (!signedIn) return respond({}, 401);
                    assert(headers["x-mtevil-csrf"] === "fixture");
                    return respond(mode === "link" ? { state } : { state: snapshot, account: owner() });
                }
                if (api === "/api/logout") {
                    assert(signedIn && headers["x-mtevil-csrf"] === "fixture");
                    signedIn = false;
                    return respond({ ok: true });
                }
                if (api === "/api/action") {
                    assert(role !== "viewer" && signedIn && headers["x-mtevil-csrf"] === "fixture");
                    actions++;
                    return respond({ checks: [] });
                }
                if (api === "/api/accounts") {
                    assert(signedIn && headers["x-mtevil-csrf"] === "fixture");
                    if (req.method() === "GET") {
                        assert(role === "admin");
                        return respond({ accounts: [owner(), ...accounts] });
                    }
                    const input = req.postDataJSON();
                    const { action, current } = input;
                    assert(current === credentials.password);
                    assert(role === "admin" || action === "self");
                    if (rejectChange) return respond({}, 403);
                    const row = account => ({ action, current, id: account.id, version: account.version });
                    if (action === "self") {
                        assert.deepEqual(input, { ...row(owner()),
                            login: role === "viewer" ? owner().login : "marina-new",
                            password: role === "viewer" ? nextPassword : "" });
                        signedIn = false;
                    } else if (action === "create") {
                        assert.deepEqual(input, { action, current, login: "tester", role: "viewer", password: nextPassword });
                        accounts.push({ id: 5, login: input.login, role: input.role, enabled: true, ready: false, version: 1 });
                    } else {
                        const peer = accounts.find(a => a.id === input.id);
                        assert(peer?.id === 5);
                        const expected = row(peer);
                        if (action === "edit") {
                            Object.assign(expected, { role: "operator", login: "tester", password: "" });
                            peer.role = input.role;
                        } else if (action === "reset_2fa") expected.password = nextPassword;
                        else if (action === "disable") peer.enabled = false;
                        else if (action === "enable") peer.enabled = true;
                        else if (action === "delete") accounts.splice(accounts.indexOf(peer), 1);
                        else assert(action === "revoke");
                        assert.deepEqual(input, expected);
                        peer.version++;
                    }
                    changes.push(action);
                    return respond({ ok: true, reauth: action === "self" });
                }
                assert.fail();
            } catch {
                errors.push(api.startsWith("/api/")?"API":"asset");
                return route.abort();
            }
        });
        const at = selector => page.locator(selector);
        const shown = selector => at(selector).waitFor();
        const hidden = async selector => assert(!await at(selector).isVisible());
        const fill = async () => {
            for (const [field, value] of Object.entries(credentials)) await at("#" + field).fill(value);
        };
        async function accessibility(screen) {
            check("accessibility " + screen);
            await page.evaluate(axe.source);
            const violations = await page.evaluate(async () => {
                const tags = ["wcag2a","wcag2aa","wcag21a","wcag21aa","wcag22aa"];
                return (await axe.run(document, { runOnly: { type: "tag", values: tags } })).violations.map(v => v.id);
            });
            if (violations.length) {
                check("axe " + screen + " " + violations.join(", "));
                assert.fail();
            }
        }
        async function checkDialog(screen) {
            await shown("#accounts-modal");
            assert(await page.evaluate(() => {
                const dlg = document.querySelector("#accounts-modal");
                return dlg.scrollWidth <= dlg.clientWidth + 1 &&
                    [...dlg.querySelectorAll('input[type="password"]')].every(e => !e.value);
            }));
            if (screen) {
                await page.screenshot({path: path.join(output, screen + "-" + theme + "-" + width + ".png")});
                await accessibility(screen);
            }
        }
        const empty = async () => {
            await shown("#login-form");
            assert(await page.evaluate(() => {
                const f = document.querySelector("#login-form");
                return [...f.querySelectorAll("input")].every(e => !e.value) &&
                    !sessionStorage.getItem("mtevil-csrf") && !document.querySelector("dialog[open]") &&
                    !document.querySelector("#enroll-key").textContent && !document.querySelector("#enroll-qr").width &&
                    !/test-user|test-node|test-owner|test-event/.test(document.body.textContent);
            }));
            await hidden("#main");
        };
        async function layout() {
            assert(await page.evaluate(async () => {
                await document.fonts.ready;
                return document.documentElement.scrollWidth <= innerWidth &&
                    [...document.querySelectorAll("header,.bar,#access,#login-form,.tools")].every(el => el.scrollWidth <= el.clientWidth + 1);
            }));
        }
        check("initial password view");
        await page.goto(origin + "/#unused");
        await empty();
        assert(page.url() === origin + "/" && polls === 0);
        await layout();
        await page.screenshot({ path: path.join(output, "login-" + theme + "-" + width + ".png"), fullPage: true });
        await accessibility("login");
        check("validation");
        await fill();
        for (const code of ["12345", "1234567", "12345a"]) {
            await at("#code").fill(code);
            await at("#signin").click();
            await shown("#login-error");
        }
        assert(!logins && !polls && !enrolls);
        for (const [code, text] of [[401, "Проверьте"], [429, "Слишком много"], [503, "недоступен"]]) {
            check("error " + code);
            status = code;
            await fill();
            await at("#code").press("Enter");
            await at("#login-error").filter({ hasText: text }).waitFor();
            assert(!await at("#password").inputValue() && !await at("#code").inputValue());
            assert(!await at("body").textContent().then(t => t.includes("private-backend-message")));
        }
        assert(!polls && logins === 3);
        check("first sign-in");
        status = 200;
        await fill();
        await at("#enroll").click();
        await shown("#enroll-qr");
        assert(enrolls === 1 && await at("#enroll-key").textContent() === secret);
        assert(await at("#enroll-qr").evaluate(n => n.width > 128));
        await layout();
        await at("#code").fill(credentials.code);
        await at("#signin").click();
        await shown("#dash");
        assert(logins === 4 && !await at("#enroll-key").textContent());
        assert(await at("#enroll-qr").evaluate(n => !n.width));
        assert(await page.evaluate(() => sessionStorage.length === 1 && sessionStorage.getItem("mtevil-csrf") === "fixture" && localStorage.length === 1));
        check("viewer");
        await layout();
        await checkRefresh(page, async (changes, asRole = "viewer") => {
            role = asRole;
            snapshot = {...state, ...changes, version:"v1.0." + ++stamp};
            await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
            await at("#version").filter({hasText:snapshot.version}).waitFor();
        });
        check("viewer permissions after refresh");
        await shown("#people-link");
        await shown("#account");
        for (const key of ["add","flow","strategy","doctor"]) await hidden('[data-action="' + key + '"]');
        assert(!await at("button.node").count());
        await at("#account").click();
        await checkDialog();
        await hidden("#account-create");
        await hidden("#account-input-role");
        await at("#account-input-current").fill(credentials.password);
        await at("#accounts-close").click();
        assert(!await at("#accounts-modal input").count());
        const confirm = async () => {
            await at("#account-input-current").fill(credentials.password);
            await at("#account-submit").click();
        };
        check("non-admin profile password change");
        await at("#account").click();
        await at("#account-input-password").fill(nextPassword);
        await confirm();
        await empty();
        await fill();
        await at("#signin").click();
        await shown("#dash");
        await page.evaluate(() => { location.hash = "people"; });
        await at("#users .row").click();
        await shown("#modal");
        assert(!await at("#detail button").count() && !actions);
        check("expiry while dialog is open");
        signedIn = false;
        await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
        await empty();
        check("operator");
        role = "operator";
        await fill();
        await at("#signin").click();
        await shown("#dash");
        await page.reload();
        await shown("#dash");
        await hidden('[data-action="add"]');
        await shown('[data-action="flow"]');
        await shown("button.node");
        await shown('[data-action="doctor"]');
        await shown("#people-link");
        await layout();
        await at("#users .row").click();
        await shown("#detail input[type=number]");
        assert(await at("#detail button").count() === 1);
        await at("#modal").press("Escape");
        await at("footer button").click();
        await at("#detail button").first().click();
        await at("#detail").filter({hasText:"Нет результатов"}).waitFor();
        assert(actions === 1);
        await at("#modal").press("Escape");
        await at('[data-action="logout"]').click();
        await empty();
        check("admin");
        role = "admin";
        await fill();
        await at("#signin").click();
        await shown('[data-action="add"]');
        await layout();
        await at("#users .row").click();
        await at("#detail").filter({ hasText: "Ссылка и QR-код" }).waitFor();
        await at("#modal").press("Escape");
        check("account list");
        await at("#account").click();
        await shown("#account-create");
        await checkDialog("accounts");
        assert(await at(".account-list .account-row").count() === 3);
        await at("#account-create").click();
        await checkDialog("create");
        check("create and reject invalid confirmation");
        await at("#account-input-login").fill("tester");
        await at("#account-input-password").fill(nextPassword);
        rejectChange = true;
        await confirm();
        await shown("#account-error");
        await checkDialog();
        rejectChange = false;
        await at("#account-input-password").fill(nextPassword);
        await confirm();
        for (const action of ["edit", "disable", "enable", "revoke", "reset_2fa", "delete"]) {
            check("account " + action);
            await at(".account-row").filter({hasText:"tester"}).click();
            await at('[data-account-action="' + action + '"]').click();
            await checkDialog();
            if (action === "edit") await at("#account-input-role").selectOption("operator");
            if (action === "reset_2fa") await at("#account-input-password").fill(nextPassword);
            await confirm();
        }
        check("profile and forced reauthentication");
        await at("#account-self").click();
        await hidden("#account-input-role");
        await at("#account-input-login").fill("marina-new");
        await confirm();
        await empty();
        assert(changes.join() === "self,create,edit,disable,enable,revoke,reset_2fa,delete,self");
        mode = "link";
        for (const address of [origin, local]) {
            check(address === origin ? "HTTPS link" : "HTTP link");
            await page.goto("about:blank");
            expectedOrigin = address;
            signedIn = false;
            await page.goto(address + "/#fixture");
            await shown("#dash");
            // The dashboard also renders on failed polls. Require actual data.
            await at("#users .row").filter({ hasText: "test-user" }).waitFor();
            assert(signedIn && page.url() === address + "/");
            await hidden("#account");
            await hidden("#login-form");
        }
        await page.evaluate(() => document.querySelector("#login-form").requestSubmit());
        check("expected login and enrollment counts");
        assert(logins === 7 && enrolls === 1);
        check("unexpected errors " + errors.join(", "));
        assert(!errors.length);
    } finally { await page.context().close(); }
}

(async () => {
    if (!output) {
        check("provide a screenshot directory");
        assert.fail();
    }
    fs.mkdirSync(output, { recursive: true });
    const browser = await chromium.launch({executablePath: process.env.CHROMIUM_PATH,
        args:["--disable-background-networking", "--host-resolver-rules=MAP * ~NOTFOUND"]});
    try {
        for (const width of [360, 1440]) for (const theme of ["dark", "light"]) {
            try {
                await run(browser, width, theme);
                console.log("Login", width, theme, "OK");
            } catch {
                console.error("Login", width, theme, "failed at", stage);
                process.exitCode = 1;
            }
        }
    } finally { await browser.close(); }
})().catch(() => { console.error("Login check failed at", stage); process.exitCode = 1; });

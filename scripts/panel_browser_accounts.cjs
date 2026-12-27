// Real HTTPS via the temporary CA and isolated Caddy in check_panel_gateway.py.
const {chromium} = require("playwright");
const {spawnSync} = require("node:child_process");
const assert = require("node:assert/strict");
const [executablePath, blocked, dns, python, modulePath] = process.argv.slice(2);
const {origin, password, initial, changed, adminKey} = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
let stage = "start";
const otp = key => {
    const code = spawnSync(python, ["-I", "-B", "-c",
        "import sys; sys.path.insert(0,sys.argv[1]); import panel_auth; print(panel_auth.otp_module().TOTP(sys.stdin.read()).now())",
        modulePath], {input:key,encoding:"utf8",timeout:5000});
    assert.equal(code.status, 0);
    return code.stdout.trim();
};
(async () => {
    const browser = await chromium.launch({executablePath, headless: true, args:[
        "--disable-background-networking", "--disable-quic",
        "--host-resolver-rules=EXCLUDE 127.0.0.1, MAP " + dns + " 127.0.0.1, MAP * ~NOTFOUND",
        "--proxy-server=http://127.0.0.1:" + blocked, "--proxy-bypass-list=" + dns
    ]});
    try {
        let errors = 0;
        async function open(width) {
            const page = await browser.newPage({serviceWorkers:"block", viewport:{width,height:900}});
            page.setDefaultTimeout(7500);
            page.on("pageerror", () => errors++);
            await page.route("**/*", route => {
                const u = new URL(route.request().url());
                if (u.origin === origin && !u.hash && !u.search) return route.continue();
                errors++;
                return route.abort();
            });
            await page.goto(origin);
            await page.waitForSelector("#login-form");
            return page;
        }
        const form = async (page, name, pass) => {
            await page.fill("#login",name);
            await page.fill("#password",pass);
        };
        const doLogin = async (page, key) => {
            const code = otp(key);
            await page.fill("#code",code);
            await page.click("#signin");
            await page.waitForSelector("#account");
            assert.equal(await page.locator("#enroll-key").textContent(),"");
            const [cookie] = await page.context().cookies();
            assert(cookie.secure && cookie.httpOnly && cookie.sameSite === "Strict" && cookie.path === "/api");
            return code;
        };
        const api = (page, path, data) => page.evaluate(async ({path,data}) => {
            const headers = {"X-Mtevil-Request":"panel","Content-Type":"application/json",
                "X-Mtevil-Csrf":sessionStorage.getItem("mtevil-csrf") || ""};
            return (await fetch("/api/"+path, {method:data?"POST":"GET", headers,
                body:data ? JSON.stringify(data) : undefined})).status;
        }, {path,data});
        stage = "admin";
        const admin = await open(1440);
        await form(admin,"owner",password);
        const first = await doLogin(admin,adminKey);
        stage = "replay";
        assert.equal(await api(admin,"login",{login:"owner",password,code:first}),401);
        assert.equal(await api(admin,"session",{token:"unused"}),404);
        stage = "create";
        await admin.click("#account");
        await admin.click("#account-create");
        await admin.fill("#account-input-login","visitor");
        await admin.selectOption("#account-input-role","viewer");
        await admin.fill("#account-input-password",initial);
        const change = async page => {
            await page.fill("#account-input-current",password);
            await page.click("#account-submit");
            await page.waitForSelector("#account-create");
        };
        await change(admin);
        await admin.locator(".account-name",{hasText:"visitor"}).waitFor();
        await admin.click("#accounts-close");
        stage = "first-factor";
        const viewer = await open(360);
        await form(viewer,"visitor",initial);
        await viewer.click("#enroll");
        await viewer.waitForSelector("#enroll-qr");
        assert.equal(await api(viewer,"state"),401);
        const key = await viewer.locator("#enroll-key").textContent();
        assert(/^[A-Z2-7]{32}$/.test(key));
        stage = "enroll";
        await doLogin(viewer,key);
        assert.equal(await api(viewer,"accounts"),403);
        assert.equal(await api(viewer,"action",{action:"doctor"}),403);
        assert.equal(await api(viewer,"enroll",{login:"visitor",password:initial}),401);
        assert.equal(await api(admin,"state"),200);
        stage = "revoke";
        await admin.click("#account");
        await admin.locator("button.account-row",{hasText:"visitor"}).click();
        await admin.click("[data-account-action=revoke]");
        await change(admin);
        assert.equal(await api(viewer,"state"),401);
        await viewer.reload();
        await viewer.waitForSelector("#login-form");
        stage = "remove";
        await admin.locator("button.account-row",{hasText:"visitor"}).click();
        await admin.click("[data-account-action=delete]");
        await change(admin);
        assert.equal(await admin.locator("button.account-row",{hasText:"visitor"}).count(),0);
        stage = "rename";
        await admin.click("#account-self");
        await admin.fill("#account-input-login","owner-renamed");
        await admin.fill("#account-input-password",changed);
        await admin.fill("#account-input-current",password);
        await admin.click("#account-submit");
        await admin.waitForSelector("#login-form");
        assert.equal(await api(admin,"state"),401);
        assert.equal(errors,0);
    } finally { await browser.close(); }
})().catch(() => { console.log(stage); process.exitCode = 1; });

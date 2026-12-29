/* Exercise actual actions against the memory-only installation. The page sees
 * delayed or superseded snapshots, like a second administrator changing keys. */
"use strict";

const assert = require("node:assert/strict");

module.exports = async function connections(page, errors, fixture, width) {
    const modal = page.locator("#modal");
    const button = name => modal.getByRole("button", { name, exact: true });
    const close = async () => {
        await modal.press("Escape");
        await modal.waitFor({state:"hidden"});
    };
    const guest = page.locator('[data-user="guest/false"]');
    const qr = modal.locator("canvas.qr");
    const input = modal.locator("input[readonly]");
    const commands = [];
    let override = {}, stamp = 0, delay = null;
    // Page routes take precedence over the context's external request guard.
    // Match only the fixture and never follow a redirect from route.fetch().
    const intercept = (api, handler) => page.route(fixture.origin + "/api/" + api, async route => {
        try {
            await handler(route);
        } catch {
            errors.push("fixture " + api + " request failed");
            await route.abort();
        }
    });
    const fetchLocal = async route => {
        const response = await route.fetch({ maxRedirects: 0, timeout: 8000 });
        assert(response.ok());
        return response;
    };
    await intercept("state", async route => {
        const response = await fetchLocal(route);
        const json = await response.json();
        Object.assign(json.state, override, {version: "v1.0." + stamp});
        await route.fulfill({ response, json });
    });
    await intercept("action", async route => {
        const action = route.request().postDataJSON().action;
        commands.push(action);
        if (action === "add" || action === "rotate") {
            const response = await fetchLocal(route);
            override = {revision:null};
            return route.fulfill({response});
        }
        if (action !== "link" || !delay) return route.continue();
        const response = await fetchLocal(route);
        delay.started();
        await delay.pending;
        await route.fulfill({ response });
    });
    async function refresh(next) {
        override = next;
        stamp++;
        await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
        await page.locator("#version").filter({hasText:"v1.0." + stamp}).waitFor();
    }
    const show = async () => {
        await guest.click();
        await button("Ссылка и QR-код").click();
        await qr.waitFor();
    };
    let stage = "start";
    try {
        await page.goto(fixture.origin + "/#" + fixture.token);
        await page.locator("#dash:not([hidden])").waitFor();
        stage = "route status matches detail";
        const route = {node:1, name:"node.example", checked_unix_ms:1000, breaker:"closed"};
        for (const [extra, expected, label] of [
            [{breaker:"open", stale:true}, "Прокси запущен", "Последний замер"],
            [{}, "Прокси запущен", "Нет замера"],
            [{probe_result:"negative_ack", probe_dc:-2}, "Часть маршрутов недоступна", "Нет связи с DC 2 · медиа"],
            [{probe_result:"transport_failure"}, "Выходы недоступны", "Нет связи"],
            [{paused:true}, "Все выходы на паузе", "Пауза"],
            [{probe_result:"positive_ack"}, "Выходы доступны", "Активный"]
        ]) {
            await refresh({egress_nodes:[{...route,...extra}]});
            assert.equal(await page.locator("#health").innerText(), expected);
            assert((await page.locator("#nodes").innerText()).includes(label));
            if(extra.probe_result==="negative_ack")
                assert.equal(await page.locator("#counts strong").innerText(), "1");
        }
        await refresh({role:"egress"});
        assert(!await page.locator("#people-link").isVisible());
        await refresh({});
        await page.locator("#people-link").click();
        assert(await page.locator("#people").evaluate(n => n.getBoundingClientRect().top < innerHeight));
        stage = "unconfirmed access";
        await page.locator('[data-action="add"]').click();
        await modal.locator("input").fill("guest");
        await button("Добавить пользователя").click();
        await modal.getByText(/Ждём подтверждения/).waitFor();
        assert.equal(await button("Получить ссылку и QR").count(), 0);
        await refresh({ access_reload_failed:true, revision:null });
        await modal.getByText(/не применил/i).waitFor();
        await refresh({});
        await button("Получить ссылку и QR").click();
        await qr.waitFor();
        assert.deepEqual(commands, ["add", "link"]);

        stage = "private link and clipboard";
        assert(!await input.isVisible());
        await page.evaluate(() => {
            Object.defineProperty(navigator, "clipboard", {value: {
                writeText() { return new Promise(resolve => { window.finishCopy = resolve; }); }
            }});
        });
        await button("Скопировать ссылку").click();
        await modal.locator("select").selectOption({label:"FakeTLS"});
        await page.evaluate(() => window.finishCopy());
        await refresh({});
        assert.equal(await modal.locator("select").inputValue(), "1");
        await button("Скопировать ссылку").waitFor();
        await page.evaluate(() => { navigator.clipboard.writeText = () => Promise.reject(new Error()); });
        await button("Скопировать ссылку").click();
        await input.waitFor();
        assert(await input.evaluate(n => n.selectionStart === 0 && n.selectionEnd === n.value.length));
        assert(await modal.evaluate(n => n.scrollWidth <= n.clientWidth + 1));
        await page.evaluate(() => { navigator.clipboard.writeText = () => Promise.resolve(); });
        await button("Скопировать ссылку").click();
        await button("Скопировано").waitFor();
        assert(!await modal.locator("#error").innerText());
        await page.evaluate(() => { navigator.clipboard.writeText = () => Promise.reject(new Error()); });
        await button("Скопировано").click();
        await button("Скопировать ссылку").waitFor();
        await modal.getByText(/вручную/).waitFor();

        stage = "clear obsolete QR and text";
        for (const change of [{revision:"next"}, {stale:true}, {unavailable:true}, {users:[]}, {running:false}]) {
            const canvas = await qr.elementHandle();
            const text = await input.elementHandle();
            const count = commands.length;
            await refresh(change);
            assert.equal(await qr.count() + await input.count(), 0);
            assert(await canvas.evaluate(n => n.width === 0));
            assert(await text.evaluate(n => n.value === ""));
            await refresh({});
            assert.equal(commands.length, count);
            assert.equal(await qr.count(), 0);
            await close();
            await show();
        }
        await close();

        stage = "hide on tab switch and restore keyboard focus";
        await show();
        await refresh({});
        await page.evaluate(() => {
            Object.defineProperty(document,"hidden",{configurable:true,value:true});
            document.dispatchEvent(new Event("visibilitychange"));
            delete document.hidden;
        });
        await modal.waitFor({state:"hidden"});
        await page.waitForFunction(() => document.activeElement?.dataset.user==="guest/false");
        assert.equal(await qr.count() + await input.count(), 0);

        stage = "failed QR keeps copy available";
        await page.evaluate(() => {
            window.drawQR = window.mtevilQR;
            window.mtevilQR = () => { throw Error(); };
        });
        await guest.click();
        await button("Ссылка и QR-код").click();
        await modal.locator("#error").filter({hasText:"QR"}).waitFor();
        assert(!await qr.isVisible());
        await button("Скопировать ссылку").click();
        await input.waitFor();
        await page.evaluate(() => { window.mtevilQR = window.drawQR; });
        await close();

        stage = "same name after a confirmed removal";
        await guest.click();
        await button("Перевыпустить ключ").click();
        await button("Перевыпустить ключ").click();
        await modal.getByText(/Ждём подтверждения/).waitFor();
        await refresh({users:[]});
        await refresh({});
        assert.equal(await button("Получить новую ссылку").count(),0);
        await close();

        stage = "late response after user removal";
        const seen = Promise.withResolvers();
        const held = Promise.withResolvers();
        delay = { started: seen.resolve, pending: held.promise, release: held.resolve };
        await guest.click();
        await button("Ссылка и QR-код").click();
        const timer = setTimeout(() => seen.reject(new Error()), 8000);
        try { await seen.promise; } finally { clearTimeout(timer); }
        await refresh({users:[]});
        await page.evaluate(() => {
            window.seenSecret = false;
            new MutationObserver(changes => {
                for (const change of changes) for (const n of change.addedNodes) {
                    const match = "canvas, input[readonly]";
                    if (n.matches?.(match) || n.querySelector?.(match)) window.seenSecret = true;
                }
            }).observe(document.querySelector("#detail"), {childList:true, subtree:true});
        });
        const answered = page.waitForResponse(fixture.origin + "/api/action");
        delay.release();
        await (await answered).finished();
        await refresh({});
        assert(!await page.evaluate(() => window.seenSecret));
        await modal.getByText(/Ссылка скрыта/).waitFor();
        assert.equal(await qr.count() + await input.count(), 0);
        assert(!errors.length);
    } catch {
        throw new Error("Connection flow " + width + " failed at " + stage + ". " + errors.join(", "));
    } finally {
        delay?.release();
    }
};

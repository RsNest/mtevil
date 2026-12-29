/* Invoked only by panel_browser.cjs --actions. No real credentials or writes. */
"use strict";

const assert = require("node:assert/strict");
const { PNG } = require("pngjs");
const jsQR = require("jsqr");

async function readQR(dialog, web="") {
    // Decode at the actual displayed size, not the larger canvas backing size.
    // The sample and its pixels stay in memory, even on assertion failures.
    const pixels = PNG.sync.read(await dialog.locator("canvas.qr").screenshot());
    const code = jsQR(new Uint8ClampedArray(pixels.data), pixels.width, pixels.height);
    const link = await dialog.locator("input[readonly]").inputValue();
    assert(link.startsWith(web?web+"webproxy?server=proxy.example&secret=":
        "https://t.me/proxy?server=proxy.example&port=443&secret=ee"));
    assert(code?.data === link);
    await dialog.getByRole("button", {name:"Скопировать ссылку",exact:true}).click();
    await dialog.getByRole("button", {name:"Скопировано",exact:true}).waitFor();
    assert(await dialog.evaluate(node => window.copied === node.querySelector("input[readonly]").value));
    return link;
}

module.exports = async function actions(page, errors, fixture, width) {
    const modal = page.locator("#modal");
    const button = name => modal.getByRole("button", { name, exact: true });
    const close = async () => {
        await modal.locator('[data-action="close"]').click();
        await modal.waitFor({ state: "hidden" });
    };
    const submit = async name => {
        await button(name).click();
        await modal.waitFor({ state: "hidden" });
    };
    const rows = page.locator("#users .row");
    const account = "guest_42";
    const guest = rows.filter({ hasText: account });
    const node = page.locator('[data-node="2"]');
    const commands = [];
    let logins = 0;
    page.on("request", req => {
        const path = new URL(req.url()).pathname;
        if (path === "/api/session") logins++;
        if (path === "/api/action") commands.push(req.postDataJSON().action);
    });

    let stage = "fragment login";
    try {
        await page.goto(fixture.origin + "/#" + fixture.token);
        await page.locator("#dash:not([hidden])").waitFor();
        assert(logins === 1 && page.url() === fixture.origin + "/");
        const cookies = await page.context().cookies();
        assert(cookies.some(c => c.name === fixture.name && c.httpOnly && c.sameSite === "Strict"));
        assert(await page.evaluate(() => !!sessionStorage.getItem("mtevil-csrf")));

        stage = "theme and session after reload";
        await page.locator("#theme").click();
        await page.reload();
        await page.locator('html[data-theme="light"] #dash:not([hidden])').waitFor();
        assert(logins === 1 && await rows.count() === 6);

        stage = "HTTPS observation in system view";
        await page.locator('footer [data-action="system"]').click();
        await modal.getByText("Сайт ответил", {exact:true}).waitFor();
        await modal.getByText(/Проверяли только сайт/).waitFor();
        await close();

        stage = "search";
        await page.locator("#query").fill("MARIA");
        assert(await rows.count() === 1 && (await rows.first().innerText()).includes("maria"));
        await page.locator("#query").clear();
        assert(await rows.count() === 6);

        stage = "add";
        await page.locator('[data-action="add"]').click();
        await modal.locator('input[type="text"]').fill(account);
        await button("Добавить пользователя").click();
        await button("Получить ссылку и QR").waitFor();
        assert(await guest.count() === 1 && await rows.count() === 7);
        assert(await modal.locator("canvas").count() === 0 && !commands.includes("link"));

        stage = "decode initial QR";
        await button("Получить ссылку и QR").click();
        await page.evaluate(() => {
            Object.defineProperty(navigator, "clipboard", {value:{
                writeText(text) { window.copied = text; return Promise.resolve(); }
            }});
        });
        const firstWeb = await readQR(modal,"tg://");
        await modal.locator("select").selectOption({label:"FakeTLS"});
        const original = await readQR(modal);
        await modal.locator("select").selectOption({label:"WEB через t.me"});
        assert(await readQR(modal,"https://t.me/") === firstWeb.replace("tg://","https://t.me/"));
        await close();
        await modal.locator("canvas").waitFor({ state: "detached" });

        stage = "user weight";
        await guest.click();
        await modal.locator('input[type="number"]').fill("5");
        await submit("Сохранить вес");
        assert((await guest.locator(".weight").innerText()).includes("5"));

        stage = "rotate with confirmation";
        await guest.click();
        await button("Перевыпустить ключ").click();
        await button("Отмена").waitFor();
        assert(!commands.includes("rotate"));
        await button("Перевыпустить ключ").click();
        await button("Получить новую ссылку").click();
        stage = "decode rotated QR";
        assert(await readQR(modal,"tg://") !== firstWeb);
        await modal.locator("select").selectOption({label:"FakeTLS"});
        assert(await readQR(modal) !== original);
        await close();

        stage = "Flow";
        await page.locator('[data-action="flow"]').click();
        await modal.locator("select").selectOption("fixed");
        await modal.locator('input[type="number"]').fill("120");
        await submit("Применить ограничение");
        assert((await page.locator("#speed").innerText()).includes("120"));

        stage = "strategy";
        await page.locator("#strategy").click();
        await modal.locator("select").selectOption("smart");
        await submit("Применить стратегию");
        assert((await page.locator("#strategy").innerText()).includes("Автовыбор"));

        stage = "pause and resume";
        await node.click();
        await submit("Приостановить выход");
        assert((await node.innerText()).includes("Пауза"));
        await node.click();
        await submit("Возобновить работу");
        assert(!(await node.innerText()).includes("Пауза"));

        stage = "doctor";
        await page.locator('[data-action="doctor"]').click();
        await modal.getByText("Локальный HTTPS", { exact: true }).waitFor();
        assert((await modal.innerText()).includes("В норме 5 из 7"));
        await modal.getByText("Ответ за 32 мс", {exact:true}).waitFor();
        const checks=modal.locator(".checks .spread");
        assert((await checks.filter({hasText:"DC 3"}).innerText()).includes("Нет замера"));
        assert((await checks.filter({hasText:"DC 4"}).innerText()).includes("Ошибка"));
        assert(await modal.evaluate(n => n.scrollTop === 0 && n.scrollWidth <= n.clientWidth + 1));
        await close();

        stage = "cancel removal";
        await guest.click();
        await button("Удалить пользователя").click();
        await button("Отмена").click();
        assert(!commands.includes("remove") && await guest.count() === 1);
        stage = "confirm removal";
        await button("Удалить пользователя").click();
        await button("Отмена").waitFor();
        assert(!commands.includes("remove"));
        await submit("Удалить пользователя");
        assert(await guest.count() === 0 && await rows.count() === 6);
        assert(commands.join() === "add,link,weight,rotate,link,flow,strategy,pause,resume,doctor,remove");

        stage = "logout";
        await page.locator('[data-action="logout"]').click();
        await page.locator("#dash").waitFor({ state: "hidden" });
        assert(await page.evaluate(() => !sessionStorage.getItem("mtevil-csrf")));
        assert(!(await page.context().cookies()).some(c => c.name === fixture.name));
        assert(errors.length === 0);
    } catch {
        // Playwright's raw errors may contain the initial URL or form values.
        throw new Error("Actions " + width + " failed at " + stage + ". " + errors.join(", "));
    }
};

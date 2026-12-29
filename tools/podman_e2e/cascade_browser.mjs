// Chromium DevTools pipe: neither credentials nor a debugging port are exposed in argv.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { setTimeout as sleep } from 'node:timers/promises';

const input = createInterface({input: process.stdin})[Symbol.asyncIterator]();
const { binary, home, uid, gid, ip, pin, url, login, password } = JSON.parse((await input.next()).value);
const origin = 'https://panel.testbed.internal';
if (new URL(url).origin !== origin || !uid || !gid) throw Error('invalid browser fixture');
const browser = spawn(binary, [
    '--headless', '--window-size=1600,1300', '--no-first-run', '--disable-background-networking',
    '--disable-sync', '--no-proxy-server', '--lang=en-US', '--remote-debugging-pipe',
    `--host-resolver-rules=MAP panel.testbed.internal ${ip}, MAP * ~NOTFOUND`,
    `--ignore-certificate-errors-spki-list=${pin}`, `--user-data-dir=${home}/profile`, 'about:blank',
], { cwd: home, uid, gid, env: { HOME: home, LANG: 'en_US.UTF-8', PATH: '/usr/bin:/bin' },
    stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });
let buffer = '', id = 0, sessionId;
const pending = new Map();
browser.stdio[4].setEncoding('utf8').on('data', data => {
    const lines = (buffer + data).split('\0');
    buffer = lines.pop();
    for (const line of lines) {
        const response = JSON.parse(line);
        pending.get(response.id)?.(response);
        pending.delete(response.id);
    }
});
function call(method, params = {}, timeout = 12000) {
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(Error(method)), timeout);
        pending.set(++id, response => {
            clearTimeout(timer);
            if (response.error) reject(Error(method)); else resolve(response.result);
        });
        browser.stdio[3].write(JSON.stringify({id, method, params, sessionId}) + '\0');
    });
}
async function evaluate(expression) {
    const r = await call('Runtime.evaluate', {expression, returnByValue: true});
    if (r.exceptionDetails) throw Error('page evaluation');
    return r.result.value;
}
let stage = 'start';
async function wait(name, expression) {
    stage = name;
    for (let i = 0; i < 100; ++i) {
        if (await evaluate(`location.origin === '${origin}' && Boolean(${expression})`)) return;
        await sleep(200);
    }
    throw Error('UI timeout');
}
async function click(name, selector) {
    await wait(name, `(${selector}) && !(${selector}).disabled`);
    await evaluate(`(${selector}).click()`);
    await sleep(180);
}
async function fill(name, selector, text) {
    await wait(name, selector);
    await evaluate(`(${selector}).focus()`);
    await call('Input.insertText', {text});
}
const el = selector => `document.querySelector('${selector}')`;
const byText = (selector, text) => `[...document.querySelectorAll('${selector}')].find(e=>e.innerText.trim()===${JSON.stringify(text)})`;
try {
    stage = 'devtools-ready';
    await call('Browser.getVersion', {}, 30000);
    stage = 'list-pages';
    const {targetInfos} = await call('Target.getTargets');
    const blank = targetInfos.find(t => t.type === 'page' && t.url === 'about:blank');
    stage = 'create-page';
    const {targetId} = blank ?? await call('Target.createTarget', {url:'about:blank'});
    stage = 'attach';
    ({sessionId} = await call('Target.attachToTarget', {targetId, flatten:true}));
    stage = 'navigate';
    const navigation = await call('Page.navigate', {url});
    if (navigation.errorText) throw Error('navigation failed');
    const form = el('form input[name=password]');
    const usersMenu = byText('a,button','Users');
    for (let attempt = 0; attempt < 2; ++attempt) {
        await wait('login-form', `document.readyState === 'complete' && ${form}`);
        const documentId = await evaluate('performance.timeOrigin');
        await fill('login', el('form input[name=username]'), login);
        await fill('password', form, password);
        await evaluate(`${form}.form.requestSubmit()`);
        // A fresh browser profile can reload the login page before the session is persisted.
        const reloaded = `performance.timeOrigin !== ${documentId} && performance.getEntriesByType('navigation')[0]?.type === 'reload' && ${form}`;
        await wait('login-result', `(${usersMenu}) || (${reloaded})`);
        if (!await evaluate(`Boolean(${reloaded})`)) break;
    }
    await click('open-users', usersMenu);
    await wait('user-table', el('tr.user-row'));
    console.log('ready');
    for await (const line of input) {
        const {kind, users, squads} = JSON.parse(line);
        const bulk = kind === 'bulk';
        if (kind === 'create') {
            await click('create', el('button[aria-label="Create"]'));
            await fill('username', el('input[name=username]:not([type=hidden])'), users[0]);
        } else {
            for (const user of users) {
                const row = byText('span.user-name',user);
                await click(kind, bulk ? `(${row})?.closest('tr').querySelector('input.user-checkbox')` : row);
            }
            if (bulk) await click('actions', el('.selection-actions button'));
        }
        const selector = bulk ? '.squad-choices label span' : 'form label.checkbox strong';
        for (const [squad, checked] of Object.entries(squads)) {
            const box = `(${byText(selector,squad)})?.closest('label').querySelector('input')`;
            await wait('squad', box);
            if (await evaluate(`(${box}).checked`) !== checked) await click('select', box);
            await wait('selection', `(${box}).checked === ${checked}`);
        }
        if (bulk) {
            await click('bulk-save', el('.squad-action button'));
            await click('confirm', el('.confirmation footer button:last-child'));
            await wait('bulk-closed', `!${el('.squad-action')}`);
        } else {
            await evaluate(`document.querySelector('input[name=username]').form.requestSubmit()`);
            await wait('form-closed', `!${el('input[name=username]')}`);
        }
        await sleep(500);
        console.log('saved');
    }
} catch {
    console.log(stage);
    process.exitCode = 1;
} finally {
    if (browser.exitCode === null && !browser.signalCode) {
        const exit = once(browser, 'exit');
        await call('Browser.close').catch(() => browser.kill());
        await exit;
    }
}

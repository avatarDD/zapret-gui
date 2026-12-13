/**
 * test_routing_unified_page.js — колонка выбора в списке маршрутов.
 *
 * Галки выделения и массовые действия показываются НЕЗАВИСИМО от режима
 * «эксперт»: раньше колонка висела на body.expert-mode, и в браузере без
 * экспертного режима (по умолчанию — у всех) чекбоксов у маршрутов просто
 * не было. Проверяется на мини-DOM: рендер страницы в двух режимах и
 * клик по галке строки (панель массовых действий).
 */

const assert = require('node:assert');
const { test } = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SRC = fs.readFileSync(
    path.join(__dirname, '..', 'web', 'js', 'pages', 'routing_unified.js'),
    'utf8');

const ROUTES = {
    ok: true,
    routes: [{
        id: 'r1', name: 'YouTube', method: 'awg:awg0', enabled: true,
        monitor_enabled: false, failover_enabled: false,
        destination: { domains: ['youtube.com'], geosite: [], geoip: [],
                       cidrs: [], list_ids: [] },
        devices: [],
    }],
};

function makeElement(id) {
    const handlers = {};
    const classes = new Set();
    return {
        id, innerHTML: '', textContent: '', style: {}, dataset: {},
        checked: false, value: '',
        handlers,
        addEventListener(ev, fn) { (handlers[ev] = handlers[ev] || []).push(fn); },
        querySelectorAll() { return []; },
        querySelector() { return null; },
        closest() { return null; },
        focus() {}, setSelectionRange() {},
        classList: {
            add(name) { classes.add(name); },
            remove(name) { classes.delete(name); },
            toggle(name, force) {
                const on = force === undefined ? !classes.has(name) : !!force;
                if (on) classes.add(name); else classes.delete(name);
            },
            contains(name) { return classes.has(name); },
        },
    };
}

function makeSandbox({ expert = false } = {}) {
    const elements = new Map();
    const calls = { get: [] };
    const body = makeElement('body');
    if (expert) body.classList.add('expert-mode');
    // Чекбокс шапки: страница синхронизирует его через
    // document.querySelector('#ru-body thead input[data-action="selectAll"]').
    const headCb = makeElement('head-cb');
    const document = {
        hidden: false,
        body,
        getElementById(id) {
            if (!elements.has(id)) elements.set(id, makeElement(id));
            return elements.get(id);
        },
        querySelectorAll() { return []; },
        querySelector(sel) { return sel.includes('selectAll') ? headCb : null; },
        addEventListener() {}, removeEventListener() {},
    };
    const sandbox = {
        console, document,
        window: { location: { origin: 'http://192.168.1.1:8080' } },
        location: { hash: '' },
        localStorage: { getItem: () => 'ru', setItem() {} },
        setInterval: () => 1, clearInterval: () => {},
        setTimeout: () => 1, clearTimeout: () => {},
        requestAnimationFrame: (fn) => { fn(); return 1; },
        API: {
            get(url) {
                calls.get.push(url);
                if (url === '/api/unified/routes') return Promise.resolve(ROUTES);
                if (url === '/api/unified/legacy')
                    return Promise.resolve({ ok: true, rules: [] });
                if (url === '/api/unified/overlaps')
                    return Promise.resolve({ ok: true, overlaps: [] });
                if (url === '/api/unified/status')
                    return Promise.resolve({ ok: true, routes: [] });
                return Promise.resolve({ ok: true });
            },
            post(url) { calls.get.push('POST ' + url); return Promise.resolve({ ok: true }); },
        },
        Toast: { success() {}, error() {}, info() {}, warning() {} },
        Confirm: { show: () => Promise.resolve(true) },
    };
    sandbox.globalThis = sandbox;
    vm.createContext(sandbox);
    vm.runInContext(SRC + '\nthis.RoutingUnifiedPage = RoutingUnifiedPage;',
                    sandbox, { filename: 'routing_unified.js' });
    return { sandbox, elements, calls, headCb, page: sandbox.RoutingUnifiedPage };
}

async function renderTable(env) {
    const container = makeElement('root');
    env.page.render(container);
    // render() не ждёт loadAux().then(refresh) — draining'им очереди
    // с запасом: цепочка await'ов (aux → routes → legacy → overlaps →
    // status) разрешается за несколько микрозадач-циклов.
    for (let i = 0; i < 10; i++) await new Promise(r => setImmediate(r));
    return container;
}

test('без экспертного режима: галки строк и «выбрать все» на месте', async () => {
    const env = makeSandbox();
    await renderTable(env);
    const html = env.elements.get('ru-body').innerHTML;
    assert.match(html, /data-action="selectAll"/);
    assert.match(html, /data-action="selectRow"/);
    assert.match(html, /<col class="ru-col-sel">/);
    // класс больше не завязан на экспертный режим
    assert.doesNotMatch(html, /ru-has-sel/);
    // «Применить» в строке — экспертная кнопка (решение юзера: не трогать)
    assert.match(html, /class="[^"]*expert-only[^"]*"\s+data-action="apply"/);
});

test('с экспертным режимом: таблица та же — разницы нет', async () => {
    const env = makeSandbox({ expert: true });
    await renderTable(env);
    const html = env.elements.get('ru-body').innerHTML;
    assert.match(html, /data-action="selectAll"/);
    assert.match(html, /data-action="selectRow"/);
    assert.match(html, /<col class="ru-col-sel">/);
    assert.match(html, /class="[^"]*expert-only[^"]*"\s+data-action="apply"/);
});

test('клик по галке строки: панель массовых действий появляется', async () => {
    const env = makeSandbox();
    const container = await renderTable(env);
    const cb = makeElement('cb');
    cb.dataset.action = 'selectRow';
    cb.dataset.id = 'r1';
    cb.checked = true;
    cb.closest = () => cb;
    for (const fn of (container.handlers['change'] || [])) fn({ target: cb });
    const bulk = env.elements.get('ru-bulk').innerHTML;
    assert.match(bulk, /Выбрано: 1/);
    assert.match(bulk, /data-action="bulk"/);
    assert.match(bulk, /data-action="clearSelection"/);
    // Шапка «выбрать все» — синхронно (LOW из ревью: раньше оставалась
    // неотмеченной до следующей перерисовки).
    assert.strictEqual(env.headCb.checked, true);

    // Снять выбор той же галкой: панель гаснет, шапка — тоже.
    cb.checked = false;
    for (const fn of (container.handlers['change'] || [])) fn({ target: cb });
    assert.strictEqual(env.headCb.checked, false);
    assert.strictEqual(env.elements.get('ru-bulk').innerHTML, '');
    assert.strictEqual(env.elements.get('ru-bulk').style.display, 'none');
});

test('чекбокс шапки: выбрать все видимые → панель и отметка', async () => {
    const env = makeSandbox();
    const container = await renderTable(env);
    const head = makeElement('head');
    head.dataset.action = 'selectAll';
    head.checked = true;
    head.closest = () => head;
    for (const fn of (container.handlers['change'] || [])) fn({ target: head });
    // Перерисовка таблицы: чекбокс шапки отмечен, панель — на месте
    assert.match(env.elements.get('ru-body').innerHTML,
                 /data-action="selectAll"[^>]*\bchecked/);
    assert.match(env.elements.get('ru-bulk').innerHTML, /Выбрано: 1/);
});

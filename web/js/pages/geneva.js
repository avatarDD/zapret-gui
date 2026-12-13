/**
 * geneva.js — «Движок обхода»: выбор nfqws2 / geneva_c и страница geneva.
 *
 * Что на странице, сверху вниз:
 *   1. Чем обходить блокировки — две плитки (nfqws2 и geneva_c): какой
 *      активен, работает ли, что у него сохранено. Переключение — с
 *      подтверждением: второй движок останавливается.
 *   2. Движок geneva — состояние, рабочая стратегия, счётчики пакетов,
 *      срабатывания деревьев и вердикт человеческим языком.
 *   3. Подбор стратегии — форма, прогресс по поколениям, лента событий,
 *      последние оценки и найденное с кнопкой «Сделать рабочей».
 *      Прерванный подбор продолжается с сохранённого места.
 *   4. Библиотека Geneva — готовые стратегии из статьи: проверить на
 *      своей сети или сразу сделать рабочей.
 *   5. Настройки движка (порты, протокол, интерфейс…) — в режиме эксперта.
 *
 * Бэкенд — api/geneva.py; логика — core/geneva_manager.py и
 * core/bypass_engine.py.
 */

const GenevaPage = (() => {
    const POLL_MS = 3000;
    let _pollTimer = null;
    let _inFlight = false;
    let _visibilityHandler = null;
    let _formFilled = false;
    let _settingsFilled = false;
    let _library = [];
    let _last = null;
    let _detectMode = '';    // 'absent' | 'broken' | 'ok' — для перерисовки блока версии

    // Выбор версии релиза и транспорт скачивания — общий под-компонент
    // (см. components/setup_ui.js), тот же, что у установки
    // sing-box/mihomo/awg. apiBase '/api/geneva' ждёт GET /releases и
    // POST /install с {tag, transport} (пустой tag — последний релиз).
    const extras = InstallExtras.create({
        globalPath: 'GenevaPage.extras',
        apiBase: '/api/geneva',
        onChange: () => _renderInstallExtras(),
    });

    const VERDICT = {
        working:    ['status-ok', 'Стратегия срабатывает на трафике'],
        not_firing: ['status-error', 'Пакеты идут через geneva, но ни одно дерево стратегии не сработало — триггер не совпадает с трафиком'],
        no_traffic: ['status-off', 'Пока ни одного пакета: откройте заблокированный сайт или проверьте порты'],
    };

    const STATUS_TEXT = {
        idle: 'Подбор не запускался',
        running: 'Идёт',
        done: 'Закончен',
        stopped: 'Остановлен — можно продолжить',
        interrupted: 'Прерван (перезагрузка или сбой) — можно продолжить',
        not_blocked: 'Сайт открывается без обхода — подбирать нечего',
        error: 'Ошибка',
    };

    function esc(s) {
        return String(s === undefined || s === null ? '' : s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;')
            .replace(/>/g, '&gt;').replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function errText(e) {
        const hint = e && e.data && e.data.hint ? ' — ' + e.data.hint : '';
        return (e && e.message ? e.message : String(e)) + hint;
    }

    function fmtTime(ts) {
        if (!ts) return '';
        const d = new Date(ts > 1e12 ? ts : ts * 1000);
        return d.toLocaleTimeString();
    }

    function fmtDate(ts) {
        if (!ts) return '';
        const d = new Date(ts > 1e12 ? ts : ts * 1000);
        return d.toLocaleString();
    }

    function fmtUptime(ms) {
        const s = Math.floor((ms || 0) / 1000);
        if (s < 60) return s + ' с';
        if (s < 3600) return Math.floor(s / 60) + ' мин';
        return Math.floor(s / 3600) + ' ч ' + Math.floor((s % 3600) / 60) + ' мин';
    }

    function num(n) {
        return (n === undefined || n === null) ? '—' : Number(n).toLocaleString();
    }

    /* ───────── разметка ───────── */

    // Части страницы. Раздел «Обход DPI» собирает их по задачам:
    // «Движок обхода» — engines, «Управление» → geneva_c — engine и
    // settings, «Стратегии» → geneva_c — library, «Подбор стратегий» →
    // geneva_c — search (web/js/components/engine_tabs.js).
    const ALL_SECTIONS = ['auto', 'engines', 'engine', 'search', 'found', 'library', 'settings'];
    // Режим «Авто»: показывать и сервисы без проблем (галочка).
    let _autoAll = false;
    let _autoFilter = '';
    let _autoMenuOpen = '';
    let _lastAuto = null;
    const _autoOrder = new Map();
    let _autoBusy = false;
    let _sections = new Set(ALL_SECTIONS);
    let _renderToken = 0;

    async function render(container, opts) {
        opts = opts || {};
        const token = ++_renderToken;
        _stopPoll();
        if (_visibilityHandler) {
            document.removeEventListener('visibilitychange', _visibilityHandler);
            _visibilityHandler = null;
        }
        _formFilled = false;
        _settingsFilled = false;
        // Поля «Авто» пересоздаются шаблоном со значениями по умолчанию —
        // отметки «уже заполнено» тоже сбрасываем: после возврата на
        // страницу опрос заново заполняет поля и галочки, иначе
        // «Сохранить» молча понижает настроенное.
        _autoSettingsShown = false;
        _listsShown = false;
        _sections = new Set(opts.sections || ALL_SECTIONS);
        const S = id => _sections.has(id);
        const header = opts.header === false ? '' : `
            <div class="page-header">
                <h1>${esc(opts.title || 'Движок обхода')}</h1>
                <span class="page-subtitle">${esc(opts.subtitle || 'Чем обходить блокировки на роутере: nfqws2 или geneva_c')}</span>
            </div>`;
        container.innerHTML = `
            ${header}
            ${S('auto') ? `
            <div class="card-grid">
                <div class="card">
                    <div class="card-title gv-auto-head">
                        <span>${esc(_tr('geneva.auto.title'))}</span>${typeof Help !== 'undefined' ? Help.button('geneva-auto') : ''}
                        <label class="gv-auto-switch">
                            <input type="checkbox" id="gv-auto-toggle">
                            <span id="gv-auto-toggle-label">${esc(_tr('geneva.auto.off_short'))}</span>
                        </label>
                    </div>
                    <div class="card-body">
                        <div class="form-hint" style="margin-bottom:8px;">${esc(_tr('geneva.auto.about'))}</div>
                        <div id="gv-auto">${esc(_tr('common.loading'))}</div>
                        <div class="gv-auto-settings">
                            <label class="form-label" for="gv-auto-workers">${esc(_tr('geneva.auto.workers'))}</label>
                            <input id="gv-auto-workers" type="number" min="1" max="64" class="form-control" value="4" title="${esc(_tr('geneva.auto.workers_hint'))}">
                            <button class="btn btn-ghost btn-sm" data-action="auto-workers-tune" title="${esc(_tr('geneva.auto.workers_tune_hint'))}">${esc(_tr('geneva.auto.workers_tune'))}</button>
                            <label class="form-label" for="gv-auto-groups">${esc(_tr('geneva.auto.max_groups'))}</label>
                            <input id="gv-auto-groups" type="number" min="1" max="64" class="form-control" value="4">
                            <label class="gv-check gv-auto-wide">
                                <input type="checkbox" id="gv-auto-tunnels" checked>
                                <span>${esc(_tr('geneva.auto.help_tunnels'))}</span>
                            </label>
                            <div class="form-hint gv-auto-wide">${esc(_tr('geneva.auto.help_tunnels_hint'))}</div>
                            <label class="gv-check gv-auto-wide"><input type="checkbox" id="gv-list-byname" checked>
                                <span>${esc(_tr('geneva.auto.lists.by_name'))}</span></label>
                            <div class="form-hint gv-auto-wide">${esc(_tr('geneva.auto.lists.by_name_hint'))}</div>
                            <label class="gv-check gv-auto-wide"><input type="checkbox" id="gv-list-split">
                                <span>${esc(_tr('geneva.auto.lists.split'))}</span></label>
                            <div class="form-hint gv-auto-wide">${esc(_tr('geneva.auto.lists.split_hint'))}</div>
                            <label class="gv-check gv-auto-wide"><input type="checkbox" id="gv-list-final" checked>
                                <span>${esc(_tr('geneva.auto.lists.final'))}</span></label>
                            <div class="form-hint gv-auto-wide">${esc(_tr('geneva.auto.lists.final_hint'))}</div>
                            <label class="gv-check gv-auto-wide"><input type="checkbox" id="gv-auto-cooldown" checked>
                                <span>${esc(_tr('geneva.auto.cooldown'))}</span></label>
                            <div class="form-hint gv-auto-wide">${esc(_tr('geneva.auto.cooldown_hint'))}</div>
                            <button class="btn btn-ghost btn-sm" data-action="auto-settings">${esc(_tr('common.save'))}</button>
                            <div class="form-hint">${esc(_tr('geneva.auto.settings_hint'))}</div>
                        </div>
                        <details class="gv-auto-lists" id="gv-auto-lists">
                            <summary>${esc(_tr('geneva.auto.lists.title'))}</summary>
                            <div class="form-hint">${esc(_tr('geneva.auto.lists.about'))}</div>
                            <div class="gv-auto-lists-grid">
                                ${['important', 'unimportant', 'no_search', 'exclude'].map(k => `
                                <div>
                                    <label class="form-label" for="gv-list-${k}">${esc(_tr('geneva.auto.lists.' + k))}</label>
                                    <textarea id="gv-list-${k}" class="form-control" rows="4" spellcheck="false" placeholder="${esc(_tr('geneva.auto.lists.ph_' + k))}"></textarea>
                                    <div class="form-hint">${esc(_tr('geneva.auto.lists.hint_' + k))}</div>
                                </div>`).join('')}
                            </div>
                            <div id="gv-list-marked" class="form-hint" hidden></div>
                            <label class="gv-check"><input type="checkbox" id="gv-list-known" checked>
                                <span>${esc(_tr('geneva.auto.lists.known'))}</span></label>
                            <div id="gv-list-asn" class="form-hint"></div>
                            <button class="btn btn-ghost btn-sm" data-action="auto-lists">${esc(_tr('geneva.auto.lists.save'))}</button>
                        </details>
                        <div id="gv-nat" class="gv-nat" hidden>
                            <label class="gv-check">
                                <input type="checkbox" id="gv-nat-toggle">
                                <span>${esc(_tr('geneva.nat.label'))}</span>
                                <span id="gv-nat-state" class="text-muted"></span>
                            </label>
                            <div class="form-hint">${esc(_tr('geneva.nat.hint'))}</div>
                            <div class="scan-note scan-note-warn" id="gv-nat-warn" hidden>
                                ${esc(_tr('geneva.nat.warn'))}
                            </div>
                        </div>
                    </div>
                </div>
            </div>` : ''}
            ${S('engines') ? `
            <div class="card-grid">
                <div class="card">
                    <div class="card-title">Чем обходить блокировки</div>
                    <div class="card-body">
                        <div id="gv-engines" class="gv-engines">Загрузка...</div>
                        <div class="form-hint" style="margin-top:8px;">
                            Работает один движок: при переключении второй
                            останавливается (и его автозапуск выключается), а его
                            стратегия и прогресс подбора сохраняются — вернуться
                            можно в любой момент.
                        </div>
                        <div class="gv-next">
                            Дальше — по задаче, у каждой вкладки nfqws2 и geneva_c:
                            <a href="#control">Управление</a> ·
                            <a href="#strategies">Стратегии</a> ·
                            <a href="#scan">Подбор стратегий</a>
                        </div>
                    </div>
                </div>
            </div>` : ''}
            ${S('engine') ? `
            <div class="card-grid">
                <div class="card">
                    <div class="card-title">Движок geneva_c</div>
                    <div class="card-body">
                        <div id="gv-detect"></div>
                        <div id="gv-engine">Загрузка...</div>
                        <div class="gv-actions">
                            <button class="btn btn-primary" id="gv-btn-start">Запустить</button>
                            <button class="btn btn-danger" id="gv-btn-stop">Остановить</button>
                            <button class="btn btn-ghost expert-only" id="gv-btn-pause">Пауза</button>
                            <button class="btn btn-ghost" id="gv-btn-log">Лог</button>
                        </div>
                        <div class="form-group" style="margin-top:12px;">
                            <label class="form-label" for="gv-strategy">Рабочая стратегия</label>
                            <div class="gv-row">
                                <input id="gv-strategy" class="form-control gv-mono gv-grow" placeholder="[TCP:flags:PA]-fragment{tcp:8:True}-| \\/">
                                <button class="btn btn-ghost" id="gv-btn-strategy">Сохранить</button>
                            </div>
                            <div class="form-hint">Стратегия Geneva — свой язык, это не аргументы nfqws2.
                                Работающий движок переключается на неё без перезапуска.</div>
                        </div>
                        <div id="gv-log-box"></div>
                    </div>
                </div>
            </div>` : ''}
            ${S('search') ? `
            <div class="card-grid">
                <div class="card">
                    <div class="card-title">Подбор стратегии geneva_c</div>
                    <div class="card-body">
                        <div class="form-hint" style="margin-bottom:10px;">
                            Генетический алгоритм Geneva сам составляет стратегии,
                            проверяет каждую на заблокированном сайте и скрещивает
                            лучшие. Прогресс сохраняется после каждого поколения:
                            остановили, перезагрузили роутер — подбор продолжится
                            с того же места.
                        </div>
                        <div class="gv-form">
                            <div class="form-group">
                                <label class="form-label" for="gv-host">Заблокированный сайт</label>
                                <input id="gv-host" class="form-control" placeholder="rutracker.org">
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="gv-probe">Чем проверять</label>
                                <select id="gv-probe" class="form-control">
                                    <option value="tls">TLS (443): ответ сервера на ClientHello</option>
                                    <option value="https">HTTPS (443): полная загрузка страницы (curl)</option>
                                    <option value="http">HTTP (80): полная загрузка страницы</option>
                                </select>
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="gv-size">Глубина поиска</label>
                                <select id="gv-size" class="form-control">
                                    <option value="quick">Быстро: 20 стратегий × 8 поколений</option>
                                    <option value="normal" selected>Обычно: 30 × 15</option>
                                    <option value="deep">Глубоко: 60 × 30 (часы)</option>
                                    <option value="custom">Своя</option>
                                </select>
                            </div>
                            <div class="form-group gv-custom-size hidden">
                                <label class="form-label">Популяция / поколений</label>
                                <div class="gv-row">
                                    <input id="gv-population" type="number" min="4" max="500" class="form-control" value="30">
                                    <input id="gv-generations" type="number" min="1" max="500" class="form-control" value="15">
                                </div>
                            </div>
                            <div class="form-group expert-only">
                                <label class="form-label" for="gv-workers">Проверок одновременно</label>
                                <input id="gv-workers" type="number" min="1" max="32" class="form-control" value="1" title="${esc(_tr('geneva.workers_hint'))}">
                            </div>
                        </div>
                        <label class="gv-check">
                            <input type="checkbox" id="gv-pause" checked>
                            приостановить работающий обход на время подбора (иначе сайт
                            «откроется» и без стратегии) — он вернётся сам
                        </label>
                        <label class="gv-check">
                            <input type="checkbox" id="gv-final-check" checked>
                            ${esc(_tr('geneva.final.label'))}
                        </label>
                        <div class="form-hint">${esc(_tr('geneva.final.hint'))}</div>
                        <label class="gv-check hidden" id="gv-zapret2-row">
                            <input type="checkbox" id="gv-zapret2" checked>
                            добавить методы zapret2 в начальную популяцию (geneva_c 2.0:
                            разрезы, фейки и подмены TLS как x-действия)
                        </label>
                        <div class="scan-note scan-note-warn" id="gv-zapret2-warn" hidden>
                            Методы zapret2 выключены: начальная популяция беднее, и стратегии
                            будут подбираться хуже или не подбираться вовсе. Для глубокого
                            подбора галку лучше вернуть.
                        </div>
                        <div class="gv-actions">
                            <button class="btn btn-primary" id="gv-btn-search">Начать подбор</button>
                            <button class="btn btn-primary hidden" id="gv-btn-resume">Продолжить</button>
                            <button class="btn btn-ghost hidden" id="gv-btn-extend" title="Продолжить законченный подбор с того же места">Ещё поколений</button>
                            <button class="btn btn-danger hidden" id="gv-btn-search-stop">Остановить</button>
                            <button class="btn btn-ghost hidden" id="gv-btn-forget">Забыть сохранённый</button>
                        </div>
                        <div id="gv-search"></div>
                    </div>
                </div>
            </div>` : ''}
            ${S('found') ? `
            <div class="card-grid">
                <div class="card">
                    <div class="card-title">${esc(_tr('geneva.found.title'))}</div>
                    <div class="card-body">
                        <div class="form-hint" style="margin-bottom:8px;">${esc(_tr('geneva.found.about'))}</div>
                        <div class="gv-actions" style="margin-bottom:8px;">
                            <button class="btn btn-ghost btn-sm" data-action="found-export">${esc(_tr('geneva.found.export'))}</button>
                            <button class="btn btn-ghost btn-sm" data-action="found-import">${esc(_tr('geneva.found.import'))}</button>
                            <input type="file" id="gv-found-file" accept=".json,.txt,application/json,text/plain" hidden>
                        </div>
                        <div id="gv-found">${esc(_tr('common.loading'))}</div>
                    </div>
                </div>
            </div>` : ''}
            ${S('library') ? `
            <div class="card-grid">
                <details class="card gv-lib-details" id="gv-lib-details" ${S('found') ? '' : 'open'}>
                    <summary class="card-title">${esc(_tr(S('found') ? 'geneva.found.library' : 'geneva.found.library_title'))}</summary>
                    <div class="card-body">
                        <div class="form-hint" style="margin-bottom:8px;">
                            Лучшие стратегии, которые geneva_c нашла против
                            блокировок в России (оценка — фитнес проверки, 100% —
                            полная загрузка; ext — нужен geneva_c 2.0). В вашей
                            сети их стоит проверить: укажите заблокированный сайт,
                            отметьте несколько и нажмите «Проверить на моей сети».
                        </div>
                        <div class="gv-row" style="margin-bottom:8px;">
                            <input id="gv-lib-host" class="form-control" style="max-width:220px;" placeholder="заблокированный сайт">
                            <select id="gv-lib-country" class="form-control" style="max-width:200px;">
                                <option value="">Все страны</option>
                            </select>
                            <select id="gv-lib-test" class="form-control" style="max-width:160px;">
                                <option value="">Все протоколы</option>
                            </select>
                            <button class="btn btn-ghost" id="gv-btn-eval">Проверить выбранные на моей сети</button>
                        </div>
                        <div id="gv-library">Загрузка...</div>
                        ${S('search') ? '' : '<div id="gv-search"></div>'}
                    </div>
                </details>
            </div>` : ''}
            ${S('settings') ? `
            <div class="card-grid expert-only">
                <div class="card">
                    <div class="card-title">Настройки движка geneva</div>
                    <div class="card-body">
                        <div class="gv-form">
                            <div class="form-group">
                                <label class="form-label" for="gv-ports">Порты сервиса</label>
                                <input id="gv-ports" class="form-control" placeholder="80,443">
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="gv-proto">Протокол</label>
                                <select id="gv-proto" class="form-control">
                                    <option value="tcp">tcp</option>
                                    <option value="udp">udp</option>
                                    <option value="tcp,udp">tcp,udp</option>
                                </select>
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="gv-iface">WAN-интерфейс</label>
                                <input id="gv-iface" class="form-control" placeholder="пусто — весь трафик">
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="gv-firewall">Firewall</label>
                                <select id="gv-firewall" class="form-control">
                                    <option value="auto">auto</option>
                                    <option value="nft">nft</option>
                                    <option value="iptables">iptables</option>
                                </select>
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="gv-first">Только первые N пакетов соединения</label>
                                <input id="gv-first" type="number" min="0" max="1000" class="form-control" placeholder="0 — все">
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="gv-loglevel">Уровень лога</label>
                                <select id="gv-loglevel" class="form-control">
                                    <option>error</option><option>warn</option><option>info</option>
                                    <option>debug</option><option>trace</option>
                                </select>
                            </div>
                        </div>
                        <label class="gv-check">
                            <input type="checkbox" id="gv-autostart">
                            поднимать geneva при загрузке роутера (если он выбран движком обхода)
                        </label>
                        <div class="gv-actions">
                            <button class="btn btn-primary" id="gv-btn-settings">Сохранить настройки</button>
                        </div>
                    </div>
                </div>
            </div>
            ${typeof Expert !== 'undefined' ? Expert.noteHtml('Настройки движка geneva (порты, интерфейс, firewall) скрыты') : ''}` : ''}
        `;

        const on = (id, fn) => {
            const el = document.getElementById(id);
            if (el) el.addEventListener('click', fn);
        };
        on('gv-btn-start', () => _engineAction('start'));
        on('gv-btn-stop', () => _engineAction('stop'));
        on('gv-btn-pause', _togglePause);
        on('gv-btn-log', _loadLog);
        on('gv-btn-strategy', () => _setStrategy(document.getElementById('gv-strategy').value, 'manual'));
        on('gv-btn-search', () => _startSearch(false));
        on('gv-btn-resume', () => _startSearch(true));
        on('gv-btn-extend', () => _extendSearch());
        on('gv-btn-search-stop', _stopSearch);
        on('gv-btn-forget', _forgetSearch);
        on('gv-btn-eval', _evalSelected);
        on('gv-btn-settings', _saveSettings);
        const toggle = document.getElementById('gv-auto-toggle');
        if (toggle) toggle.addEventListener('change', () => _autoToggle(toggle.checked));
        const ffile = document.getElementById('gv-found-file');
        if (ffile) ffile.addEventListener('change', () => {
            _importFound(ffile.files && ffile.files[0]);
            ffile.value = '';
        });
        const nat = document.getElementById('gv-nat-toggle');
        if (nat) nat.addEventListener('change', () => _natToggle(nat.checked));
        const onChange = (id, fn) => {
            const el = document.getElementById(id);
            if (el) el.addEventListener('change', fn);
        };
        onChange('gv-size', _toggleCustomSize);
        onChange('gv-lib-country', _renderLibrary);
        onChange('gv-lib-test', _renderLibrary);
        onChange('gv-zapret2', e => {
            // реальное состояние движка, а не «точно ext»: строку мог
            // раскрыть только живой detect
            _renderZapret2Row(((_last || {}).detect || {}).ext);
            if (!e.target.checked)
                Toast.warning(_tr('geneva.search.zapret2_off'));
        });
        container.addEventListener('click', _delegatedClick);
        // меню «⋯» строки сервиса переживает перерисовку опросом
        container.addEventListener('toggle', e => {
            const d = e.target;
            // раскрыли списки — свежие с сервера (их меняют и меню, и MCP)
            if (d && d.id === 'gv-auto-lists' && d.open) { _loadAutoLists(true); return; }
            if (!d || !d.dataset || d.dataset.menu === undefined) return;
            if (d.open) _autoMenuOpen = d.dataset.menu;
            else if (_autoMenuOpen === d.dataset.menu) _autoMenuOpen = '';
        }, true);

        _visibilityHandler = () => {
            if (document.hidden) _stopPoll();
            else _startPoll();
        };
        document.addEventListener('visibilitychange', _visibilityHandler);

        // Библиотека исследований под «Стратегиями» свёрнута: geneva
        // library зовём, только когда её раскрыли.
        const libDetails = document.getElementById('gv-lib-details');
        let libLoaded = false;
        const loadLib = () => {
            if (libLoaded || !libDetails || !libDetails.open) return null;
            libLoaded = true;
            return _loadLibrary();
        };
        if (libDetails) libDetails.addEventListener('toggle', loadLib);
        await Promise.all([_refresh(), _loadConfig(),
                           S('auto') ? _loadNat() : null,
                           S('library') ? loadLib() : null,
                           S('found') ? _loadFound() : null,
                           extras.loadTransports()]);
        // Пока ждали ответы, со страницы ушли (destroy) или её
        // перерисовали: опрос от старого рендера тёк бы вечно.
        if (token !== _renderToken) return;
        _startPoll();
    }

    function destroy() {
        _renderToken++;
        _stopPoll();
        if (_visibilityHandler) {
            document.removeEventListener('visibilitychange', _visibilityHandler);
            _visibilityHandler = null;
        }
    }

    function _startPoll() {
        _stopPoll();
        _pollTimer = setInterval(_refresh, POLL_MS);
    }

    function _stopPoll() {
        if (_pollTimer) clearInterval(_pollTimer);
        _pollTimer = null;
    }

    async function _refresh() {
        if (_inFlight || document.hidden) return;
        _inFlight = true;
        try {
            const [st, engines, auto] = await Promise.all([
                API.get('/api/geneva/status'),
                _sections.has('engines') ? API.get('/api/bypass/engine') : null,
                (_sections.has('auto') || _sections.has('search')) ? API.get('/api/geneva/auto' + (_autoAll ? '?all=1' : '')) : null,
            ]);
            _last = st;
            _renderAuto(auto);
            _renderAutoSettings(auto);
            _renderEngines(engines);
            _renderDetect(st.detect || {});
            _renderZapret2Row((st.detect || {}).ext);
            _renderEngine(st.engine || {}, st.active_engine, st.detect || {});
            _renderSearch(st.search || {}, auto);
        } catch (e) {
            const el = document.getElementById('gv-engine');
            if (el) el.innerHTML = `<div class="text-error">Ошибка: ${esc(errText(e))}</div>`;
        } finally {
            _inFlight = false;
        }
    }

    /* ───────── режим «Авто» ───────── */

    /** Перевод с подстановкой; ключа нет в словаре — сам ключ. */
    function _tr(key, vars) {
        return (typeof i18n !== 'undefined') ? i18n.t(key, vars || {}) : key;
    }

    const AUTO_PRIO_BADGE = {
        important: 'badge-warning', normal: 'badge-ghost', low: 'badge-muted', background: 'badge-muted',
    };
    const AUTO_BADGE = {
        applied: 'badge-success', degraded: 'badge-warning',
        searching: 'badge-info', blocked: 'badge-danger',
        suspected: 'badge-warning', not_found: 'badge-danger',
        ip_blocked: 'badge-danger', fallback: 'badge-muted',
        not_blocked: 'badge-muted', watching: 'badge-muted',
    };

    /** Что делает подбор сервиса сейчас: перебор geneva с числом идущих
     *  проверок, проверка на трафике или связанных ресурсов. */
    function _searchLine(x) {
        if (!x) return '';
        const counts = x.threads ? _tr('geneva.auto.probing', {
            n: x.probing || 0, m: x.threads, k: x.checked || 0 }) : '';
        if (x.phase === 'evolve') {
            const gen = _tr('geneva.auto.evolve_gen', { gen: Math.max(0, x.generation || 0), total: x.generations || '?' });
            return [gen, counts].filter(Boolean).join(' · ');
        }
        if ((x.phase === 'quick' || x.phase === 'catalog') && counts) {
            return _tr('geneva.auto.known', { counts });
        }
        if (x.phase === 'related' && x.strategy) return _tr('geneva.auto.related', { strategy: x.strategy });
        return x.strategy ? _tr('geneva.auto.trying', { strategy: x.strategy }) : '';
    }

    function _renderAuto(a) {
        const box = document.getElementById('gv-auto');
        if (!box || !a) return;
        _lastAuto = a;
        const toggle = document.getElementById('gv-auto-toggle');
        const label = document.getElementById('gv-auto-toggle-label');
        if (toggle && !_autoBusy) toggle.checked = !!a.enabled;
        if (label) label.textContent = _tr(a.enabled ? 'geneva.auto.on' : 'geneva.auto.off_short');
        if (!a.enabled) {
            box.innerHTML = `<div class="text-muted">${esc(_tr('geneva.auto.off'))}</div>`
                + _autoProblems(a);
            return;
        }
        const c = a.counts || {};
        const applied = (c.applied || 0) + (c.degraded || 0);
        const busy = (c.suspected || 0) + (c.blocked || 0) + (c.searching || 0);
        const nobypass = (c.not_found || 0) + (c.ip_blocked || 0);
        const phase = a.running ? _tr('geneva.auto.phase.' + (a.phase || 'watching'))
                                : _tr('geneva.auto.waiting');
        const sr = a.search || {};
        const par = sr.running && sr.workers
            ? ` (${esc(_tr('geneva.auto.parallel', { done: sr.done || 0, total: sr.total || '?', workers: sr.workers }))})` : '';
        const many = (a.searches || []).filter(x => x.running);
        const searchLine = many.length > 1
            ? ` · ${esc(_tr('geneva.auto.searches', { n: many.length, names: many.map(x => x.name || x.key).join(', ') }))}`
            : (sr.running && sr.name
                ? ` · ${esc(sr.name)}: ${esc(_tr('geneva.auto.phase.searching'))}${par}` : '');
        const extra = [];
        if (a.host && a.host.pid) extra.push(_tr('geneva.auto.by_name_on', { n: a.host.profiles || 0 }));
        if (a.detector && a.detector.running) extra.push(_tr('geneva.auto.detector_on'));
        const searches = (a.searches && a.searches.length ? a.searches : (sr.running ? [sr] : []));
        const tryingOf = {};
        searches.forEach(x => { if (x.key) tryingOf[x.key] = x; });
        // Порядок строк не скачет на каждом опросе: место сервиса — где
        // его увидели впервые, новые — в конец.
        const services = (a.services || []).slice();
        services.forEach(s => { if (!_autoOrder.has(s.key)) _autoOrder.set(s.key, _autoOrder.size); });
        services.sort((x, y) => _autoOrder.get(x.key) - _autoOrder.get(y.key));
        const flt = _autoFilter.trim().toLowerCase();
        const shown = flt ? services.filter(s => [s.name, s.key, s.address, s.host, s.transport, s.app, s.kind]
            .some(v => String(v || '').toLowerCase().includes(flt))) : services;
        const rows = shown.map(s => {
            const trying = s.status === 'searching' ? _searchLine(tryingOf[s.key]) : '';
            const status = _tr('geneva.auto.as.' + s.status);
            const prio = s.priority_name || 'normal';
            const marks = (s.pinned ? ' 📌' : '') + (s.user_priority ? ' ✎' : '');
            return `<tr>
                <td title="${esc(s.key)}">${esc(s.name || s.key)}${s.family ? ` <span class="text-muted">· ${esc(s.family)}</span>` : ''}</td>
                <td><span class="badge ${AUTO_PRIO_BADGE[prio] || 'badge-muted'}" title="${esc(_tr('geneva.auto.prio_tip'))}">${esc(_tr('geneva.auto.prio.' + prio))}</span>${marks}</td>
                <td><span class="badge ${AUTO_BADGE[s.status] || 'badge-muted'}">${esc(status === 'geneva.auto.as.' + s.status ? s.status_text : status)}</span></td>
                <td class="text-muted">${esc(trying || s.why || '')}</td>
                <td class="gv-mono gv-ellipsis" title="${esc(s.strategy || '')}">${esc(s.strategy || '—')}</td>
                <td>${_autoMenu(s)}</td>
            </tr>`;
        }).join('');
        const table = services.length ? `
            <input type="search" id="gv-auto-filter" class="form-control gv-auto-filter" placeholder="${esc(_tr('geneva.auto.filter'))}" value="${esc(_autoFilter)}">
            <button class="btn btn-ghost btn-sm" id="gv-auto-purge" title="${esc(_tr('geneva.auto.purge_tip'))}">${esc(_tr('geneva.auto.purge'))}</button>
            ${rows ? `<div class="table-wrap"><table class="table gv-auto-table">
                <thead><tr>
                    <th>${esc(_tr('geneva.auto.col_service'))}</th>
                    <th>${esc(_tr('geneva.auto.col_priority'))}</th>
                    <th>${esc(_tr('geneva.auto.col_status'))}</th>
                    <th>${esc(_tr('geneva.auto.col_why'))}</th>
                    <th>${esc(_tr('geneva.auto.col_strategy'))}</th>
                    <th></th>
                </tr></thead>
                <tbody>${rows}</tbody>
            </table></div>` : `<div class="text-muted">${esc(_tr('geneva.auto.filter_empty'))}</div>`}`
            : `<div class="text-muted">${esc(_tr('geneva.auto.empty'))}</div>`;
        // У профилей (geneva_c 2.0) очередь общая — диапазон процесса, а
        // различает их имя профиля: по нему geneva считает потоки.
        // Строка показывает имена (домены), адреса — в подсказке: точнее.
        const groups = (a.groups || []).map(g => {
            const st = g.stats || {}, rate = g.rate || {};
            const badge = g.profile
                ? `<span class="badge badge-ghost" title="${esc(_tr('geneva.auto.queue', { queue: g.queue }))}">${esc(g.profile)}</span>`
                : `<span class="badge badge-ghost">${esc(_tr('geneva.auto.queue', { queue: g.queue }))}</span>`;
            const targets = g.targets || [];
            const names = (g.names && g.names.length) ? g.names : targets;
            return `<li>${badge}
                <span class="gv-mono">${esc(g.strategy)}</span>
                <div class="text-muted" title="${esc(targets.join('; '))}">${esc((g.services || []).length)} · ${esc(names.join('; '))}</div>
                <div class="text-muted">${esc(_tr('geneva.auto.counters', {
                    pkts: num((st.pkts_out || 0) + (st.pkts_in || 0)),
                    rate: (rate.pkts_out || 0) + (rate.pkts_in || 0),
                    triggered: num(st.triggered || 0) }))}${g.error ? ' · <span class="text-error">' + esc(g.error) + '</span>' : ''}</div>
            </li>`;
        }).join('');
        // Опрос перерисовывает карточку: раскрытые блоки не должны
        // захлопываться сами.
        const opened = new Set(Array.from(box.querySelectorAll
            ? box.querySelectorAll('details[open]') : []).map(d => d.dataset.k));
        const journal = (a.journal || []).slice(-60).reverse().map(j =>
            `<div class="gv-auto-log-${esc(j.level)}"><span class="text-muted">${esc(fmtTime(j.ts))}</span> ${esc(j.text)}</div>`).join('');
        // Почему подборов идёт меньше, чем задано, — видно сразу, а не в
        // свёрнутом блоке списков: у группы только один подбор (иначе
        // пробные стратегии делят один адрес), а свободных групп нет,
        // пока их держат работающие стратегии.
        const fewer = a.running && a.split_workers && (a.search_slots || 0) < (a.search_slots_wanted || 0);
        const slotsLine = fewer
            ? _tr('geneva.auto.split_now', { n: a.search_slots, m: a.search_slots_wanted })
            : '';
        // Границы книги видны: сколько мест занято из капа (кап 1000,
        // при переполнении первыми вытесняются свободные Minor'ы).
        const cap = a.book_cap || 0;
        const used = a.total || 0;
        const capLine = cap > 0 ? `
            <div class="gv-auto-cap" title="${esc(_tr('geneva.auto.book_cap_tip', { used, cap }))}">
                <div class="text-muted">${esc(_tr('geneva.auto.book_cap', { used, cap }))}</div>
                <div class="gv-auto-cap-track"><div class="gv-auto-cap-fill${used >= cap ? ' full' : ''}" style="width:${Math.min(100, Math.round((used / cap) * 100))}%"></div></div>
            </div>` : '';
        box.innerHTML = `
            <div class="gv-auto-status"><strong>${esc(phase)}</strong>${searchLine}</div>
            ${slotsLine ? `<div class="text-muted">${esc(slotsLine)}</div>` : ''}
            ${extra.length ? `<div class="text-muted">${esc(extra.join(' · '))}</div>` : ''}
            <div class="text-muted">${esc(_tr('geneva.auto.summary', {
                total: a.total || 0, applied, busy, nobypass, flows: a.connections || 0 }))}</div>
            ${capLine}
            ${_autoProblems(a)}
            <label class="gv-check"><input type="checkbox" id="gv-auto-all" ${_autoAll ? 'checked' : ''}>
                ${esc(_tr('geneva.auto.show_all'))}</label>
            ${table}
            <details class="gv-auto-details" data-k="groups" ${opened.has('groups') ? 'open' : ''}><summary>${esc(_tr('geneva.auto.groups'))} (${(a.groups || []).length})</summary>
                ${groups ? `<ul class="gv-auto-groups">${groups}</ul>` : `<div class="text-muted">${esc(_tr('geneva.auto.no_groups'))}</div>`}
            </details>
            <details class="gv-auto-details" data-k="log" ${opened.has('log') ? 'open' : ''}><summary>${esc(_tr('geneva.auto.log'))}</summary>
                <div class="gv-auto-log">${journal}</div>
            </details>`;
        const all = document.getElementById('gv-auto-all');
        if (all) all.addEventListener('change', () => { _autoAll = all.checked; _refresh(); });
        const fl = document.getElementById('gv-auto-filter');
        if (fl) {
            fl.addEventListener('input', () => {
                _autoFilter = fl.value;
                _renderAuto(_lastAuto);
                const again = document.getElementById('gv-auto-filter');
                if (again) { again.focus(); again.setSelectionRange(again.value.length, again.value.length); }
            });
        }
        const purge = document.getElementById('gv-auto-purge');
        if (purge) purge.addEventListener('click', _autoPurgeStubs);
    }

    function _autoMenu(s) {
        const item = (act, label) =>
            `<button class="btn btn-ghost btn-sm" data-auto-act="${act}" data-key="${esc(s.key)}">${esc(_tr(label))}</button>`;
        const open = _autoMenuOpen === s.key ? 'open' : '';
        return `<details class="gv-auto-menu" data-menu="${esc(s.key)}" ${open}>
            <summary title="${esc(_tr('geneva.auto.menu'))}">⋯</summary>
            <div class="gv-auto-menu-list">
                ${item('check', 'geneva.auto.act.check')}
                ${s.user_priority !== 'important' ? item('important', 'geneva.auto.act.important') : ''}
                ${s.user_priority ? item('default', 'geneva.auto.act.default') : ''}
                ${s.user_priority !== 'unimportant' ? item('unimportant', 'geneva.auto.act.unimportant') : ''}
                ${s.strategy ? item(s.pinned ? 'unpin' : 'pin', s.pinned ? 'geneva.auto.act.unpin' : 'geneva.auto.act.pin') : ''}
                ${item('try', 'geneva.auto.act.try')}
                ${item('nosearch', 'geneva.auto.act.no_search')}
                ${item('reset', 'geneva.auto.reset')}
                ${item('delete', 'geneva.auto.delete')}
            </div>
        </details>`;
    }

    async function _autoAct(act, key) {
        _autoMenuOpen = '';
        const calls = {
            check: ['check-now', {}],
            important: ['priority', { value: 'important' }],
            default: ['priority', { value: 'default' }],
            unimportant: ['priority', { value: 'unimportant' }],
            pin: ['pin', { pinned: true }],
            unpin: ['pin', { pinned: false }],
            nosearch: ['no-search', {}],
        };
        try {
            if (act === 'reset') return _autoReset(key);
            if (act === 'delete') return _autoDelete(key);
            if (act === 'nflog') return _installNflog();
            if (act === 'try') {
                const strategy = (window.prompt(_tr('geneva.auto.try_prompt')) || '').trim();
                if (!strategy) return;
                await API.post('/api/geneva/auto/try', { key, strategy }, { timeout: 30000 });
                Toast.info(_tr('geneva.auto.try_started'));
            } else {
                const [path, body] = calls[act];
                await API.post('/api/geneva/auto/' + path, Object.assign({ key }, body));
                Toast.success(_tr('geneva.auto.act_done'));
                // «Не подбирать» меняет списки, важность — отметки
                // сервисов: форма не должна вернуть старое при сохранении
                if (act === 'nosearch' || act === 'important'
                    || act === 'unimportant' || act === 'default') {
                    await _loadAutoLists(true);
                }
            }
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    let _listsShown = false;

    async function _loadAutoLists(force) {
        if (_listsShown && !force) return;
        let r;
        try {
            r = await API.get('/api/geneva/auto/lists');
        } catch (e) {
            return;
        }
        for (const k of ['important', 'unimportant', 'no_search', 'exclude']) {
            const el = document.getElementById('gv-list-' + k);
            if (el && Array.isArray(r[k])) el.value = r[k].join('\n');
        }
        const ck = (id, v) => { const el = document.getElementById(id); if (el && typeof v === 'boolean') el.checked = v; };
        ck('gv-list-known', r.known_important);
        ck('gv-list-byname', r.by_name);
        ck('gv-list-split', r.split_workers);
        ck('gv-list-final', r.final_check);
        // Отметки отдельных сервисов (меню ⋯ строки) — не списки: они
        // живут в книге, поэтому в текстовых полях их не видно. Показываем
        // отдельной строкой, иначе «важные» сверху выглядят загадкой.
        const marked = document.getElementById('gv-list-marked');
        if (marked) {
            const parts = [];
            for (const k of ['important', 'unimportant']) {
                const names = ((r.marked || {})[k] || []).map(x => x.name || x.service);
                if (names.length) parts.push(`${_tr('geneva.auto.lists.marked_' + k)}: ${names.join(', ')}`);
            }
            marked.hidden = !parts.length;
            marked.textContent = parts.join(' · ');
        }
        const asn = document.getElementById('gv-list-asn');
        if (asn) {
            const items = Object.entries(r.asn || {}).map(([n, x]) =>
                _tr('geneva.auto.lists.asn_item', { asn: n, n: x.prefixes || 0 }));
            asn.textContent = items.length ? _tr('geneva.auto.lists.asn', { items: items.join(', ') }) : '';
        }
        _listsShown = true;
    }

    async function _saveAutoLists() {
        const body = {};
        for (const k of ['important', 'unimportant', 'no_search', 'exclude']) {
            const el = document.getElementById('gv-list-' + k);
            if (el) body[k] = el.value;
        }
        const ck = id => !!(document.getElementById(id) || {}).checked;
        body.known_important = ck('gv-list-known');
        body.by_name = ck('gv-list-byname');
        body.split_workers = ck('gv-list-split');
        body.final_check = ck('gv-list-final');
        try {
            await API.post('/api/geneva/auto/lists', body, { timeout: 30000 });
            Toast.success(_tr('geneva.auto.lists.saved'));
            await _loadAutoLists(true);
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    function _autoProblems(a) {
        const det = a.detector || {};
        const fix = a.nflog_fix || {};
        // Строку про NFLOG рисуем отдельным блоком с кнопкой — в общем
        // списке ошибок она была бы вторым экземпляром того же текста.
        const isNflog = t => /NFLOG/.test(t);
        const list = (a.problems || []).filter(t => !isNflog(t));
        if (a.offload) list.unshift(_tr('geneva.auto.offload'));
        const need = det.reason === 'no_nflog' || (a.problems || []).some(isNflog);
        const btn = fix.can_auto_install
            ? `<button class="btn btn-secondary btn-sm" data-auto-act="nflog">${esc(_tr('geneva.auto.nflog_install'))}</button>`
            : '';
        const why = need && !fix.can_auto_install ? `<div class="text-muted">${esc(fix.instructions || '')}</div>` : '';
        const nflog = need
            ? `<div class="gv-auto-fix">${esc(_tr('geneva.auto.nflog_fix'))}${btn}</div>${why}`
            : '';
        return (list.length ? `<div class="text-error">${list.map(esc).join('<br>')}</div>` : '') + nflog;
    }

    /** Поставить модуль NFLOG кнопкой — детектор geneva включается сам.
     *  Вывод установки показываем только при неудаче: при успехе хватает
     *  тоста и того, что строка проблемы исчезнет со следующего среза. */
    async function _installNflog() {
        let r;
        try {
            r = await API.post('/api/diagnostics/nflog-deps/install', {}, { timeout: 30000 });
        } catch (e) {
            Toast.error(errText(e));
            return;
        }
        if (!r || !r.ok) {
            Toast.error((r && r.error) || _tr('geneva.auto.nflog_failed'));
            return;
        }
        Toast.info(_tr('geneva.auto.nflog_started'));
        for (let i = 0; i < 90; i += 1) {
            await new Promise(res => setTimeout(res, 2000));
            let st = null;
            try {
                st = await API.get('/api/diagnostics/nflog-deps/install/status');
            } catch (_) { break; }
            if (st && st.running) continue;
            const res = (st && st.result) || {};
            if (res.ok) Toast.success(_tr('geneva.auto.nflog_done'));
            else if (res.needs_reboot) Toast.warning(_tr('geneva.auto.nflog_reboot'));
            else Toast.error(_tr('geneva.auto.nflog_failed') + (res.output ? ' — ' + String(res.output).slice(-300) : ''));
            break;
        }
        _refresh();
    }

    async function _autoToggle(on) {
        _autoBusy = true;
        try {
            if (!on) {
                await API.post('/api/geneva/auto/disable', {}, { timeout: 60000 });
                Toast.info(_tr('geneva.auto.disabled'));
                return;
            }
            try {
                await API.post('/api/geneva/auto/enable', {}, { timeout: 60000 });
            } catch (e) {
                if (!(e.data && e.data.error_code === 'need_confirm')) throw e;
                const ok = await Confirm.show(_tr('geneva.auto.confirm_title'),
                    esc(_tr('geneva.auto.confirm_text')),
                    { confirmLabel: _tr('geneva.auto.confirm_ok') });
                if (!ok) return;
                await API.post('/api/geneva/auto/enable', { confirm: true }, { timeout: 90000 });
            }
            Toast.success(_tr('geneva.auto.enabled'));
            // сервер выключил ускорение NAT — карточка должна показать
            // это сразу, не дожидаясь перерисовки страницы
            _loadNat();
        } catch (e) {
            Toast.error(errText(e) + (e.data && e.data.hint ? ' — ' + e.data.hint : ''));
        } finally {
            _autoBusy = false;
            _refresh();
        }
    }

    /* ───────── ускорение NAT роутера ───────── */
    // Опросом не читается: на Keenetic состояние — запуск ndmc.

    // Галка методов zapret2: строка видна только с geneva_c 2.0, и пока
    // она снята — под ней яркое предупреждение (не только toast при
    // переключении: старые пользователи со снятой галкой должны видеть
    // возможную причину ненахождения стратегий прямо на странице).
    function _renderZapret2Row(ext) {
        const row = document.getElementById('gv-zapret2-row');
        const z2 = document.getElementById('gv-zapret2');
        const warn = document.getElementById('gv-zapret2-warn');
        if (row) row.classList.toggle('hidden', !ext);
        if (warn) warn.hidden = !(ext && z2 && !z2.checked);
    }

    function _renderNat(n) {
        const box = document.getElementById('gv-nat');
        if (!box) return;
        box.hidden = !(n && n.supported);
        if (box.hidden) return;
        const t = document.getElementById('gv-nat-toggle');
        if (t) t.checked = !!n.enabled;
        const st = document.getElementById('gv-nat-state');
        if (st) {
            const parts = [];
            if (n.software) parts.push(_tr('geneva.nat.software'));
            if (n.hardware) parts.push(_tr('geneva.nat.hardware'));
            st.textContent = ' — ' + (parts.length ? parts.join(', ') : _tr('geneva.nat.off'));
        }
        // включённое ускорение — яркая причина, почему стратегии могут
        // не подбираться: видно без открытия подтверждения
        const w = document.getElementById('gv-nat-warn');
        if (w) w.hidden = !n.enabled;
    }

    async function _loadNat() {
        try {
            _renderNat(await API.get('/api/geneva/nat-offload'));
        } catch (e) {
            _renderNat(null);
        }
    }

    async function _natToggle(on) {
        const t = document.getElementById('gv-nat-toggle');
        const ok = await Confirm.show(_tr('geneva.nat.confirm_title'),
            esc(_tr(on ? 'geneva.nat.confirm_on' : 'geneva.nat.confirm_off')),
            { confirmLabel: _tr(on ? 'geneva.nat.turn_on' : 'geneva.nat.turn_off') });
        if (!ok) {
            if (t) t.checked = !on;
            return;
        }
        if (t) t.disabled = true;
        try {
            const res = await API.post('/api/geneva/nat-offload',
                { enabled: on, confirm: true }, { timeout: 60000 });
            _renderNat(res);
            Toast.success(_tr(on ? 'geneva.nat.done_on' : 'geneva.nat.done_off'));
        } catch (e) {
            Toast.error(errText(e));
            await _loadNat();
        } finally {
            if (t) t.disabled = false;
            _refresh();
        }
    }

    let _autoSettingsShown = false;

    function _renderAutoSettings(a) {
        // поля заполняются с сервера один раз за перерисовку: опрос не
        // должен затирать то, что пользователь сейчас вводит. Во
        // вкладке «Скан стратегий» (sections:['search']) карточки нет —
        // выходим, не тратя однократность: иначе после хаба основная
        // страница останется со значениями шаблона.
        if (_autoSettingsShown || !a) return;
        const w = document.getElementById('gv-auto-workers');
        if (!w) return;
        const g = document.getElementById('gv-auto-groups');
        if (w && a.workers) w.value = a.workers;
        if (g && a.max_groups) g.value = a.max_groups;
        const t = document.getElementById('gv-auto-tunnels');
        if (t && typeof a.help_tunnels === 'boolean') t.checked = a.help_tunnels;
        const cd = document.getElementById('gv-auto-cooldown');
        if (cd && typeof a.retry_cooldown === 'boolean') cd.checked = a.retry_cooldown;
        _autoSettingsShown = true;
        _loadAutoLists();
    }

    // Возврат — сохранилось ли.
    async function _saveAutoSettings() {
        // Пустое или нечисловое поле не отправляем вовсе: сервер не
        // меняет пропущенную настройку. Иначе «Сохранить» после
        // перерисовки страницы или с полем, которое браузер не признал
        // числом (type="number" отдаёт пустую строку), отдаёт
        // «max_groups: целое от 1 до 64» и не сохраняет ничего.
        const num = id => {
            const el = document.getElementById(id);
            const raw = el ? String(el.value || '').trim() : '';
            if (!raw) return null;
            const n = Number(raw);
            return Number.isFinite(n) ? n : null;
        };
        const body = {};
        const w = num('gv-auto-workers');
        const g = num('gv-auto-groups');
        if (w !== null) body.workers = w;
        if (g !== null) body.max_groups = g;
        const t = document.getElementById('gv-auto-tunnels');
        if (t) body.help_tunnels = !!t.checked;
        // Галочки режима вынесены из блока списков в карточку — карточная
        // кнопка сохраняет всё, что видно на экране.
        for (const [id, key] of [['gv-list-byname', 'by_name'],
                                  ['gv-list-split', 'split_workers'],
                                  ['gv-list-final', 'final_check'],
                                  ['gv-auto-cooldown', 'retry_cooldown']]) {
            const el = document.getElementById(id);
            if (el) body[key] = !!el.checked;
        }
        try {
            const res = await API.post('/api/geneva/auto/settings', body);
            Toast.success(_tr('geneva.auto.settings_saved', { workers: res.workers, groups: res.max_groups }));
            return true;
        } catch (e) {
            Toast.error(errText(e));
            return false;
        }
    }

    // Кнопка «Авто» у числа «потоков»: сервер советует по железу роутера
    // (ядра и память). Только заполняет поле — осознанно выставленное
    // число не затираем, итог решает кнопка «Сохранить».
    async function _tuneAutoWorkers() {
        try {
            const res = await API.get('/api/geneva/auto/workers-suggest');
            if (!res || !res.ok) throw new Error(errText(res));
            const w = document.getElementById('gv-auto-workers');
            if (w && Number.isFinite(res.workers)) w.value = res.workers;
            Toast.info(res.mem_available_mb > 0
                ? _tr('geneva.auto.workers_suggest', {
                    workers: res.workers, cpu: res.cpu,
                    mem: res.mem_available_mb })
                : _tr('geneva.auto.workers_suggest_unknown', {
                    workers: res.workers }));
        } catch (e) {
            Toast.error(errText(e));
        }
    }

    async function _autoReset(key) {
        try {
            await API.post('/api/geneva/auto/reset', { key });
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    async function _autoDelete(key) {
        const s = ((_lastAuto || {}).services || []).find(x => x.key === key);
        const ok = await Confirm.show(_tr('geneva.auto.delete_title'),
            esc(_tr('geneva.auto.delete_text', { name: (s && s.name) || key })),
            { confirmLabel: _tr('geneva.auto.delete_ok') });
        if (!ok) return;
        try {
            await API.post('/api/geneva/auto/delete', { key });
            Toast.success(_tr('geneva.auto.delete_done'));
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    async function _autoPurgeStubs() {
        const ok = await Confirm.show(_tr('geneva.auto.purge_title'),
            esc(_tr('geneva.auto.purge_text')),
            { confirmLabel: _tr('geneva.auto.purge_ok') });
        if (!ok) return;
        try {
            const r = await API.post('/api/geneva/auto/delete-stubs', {});
            Toast.success(_tr('geneva.auto.purge_done', { n: (r && r.removed) || 0 }));
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    /* ───────── рабочие стратегии (вкладка «Стратегии») ───────── */

    async function _loadFound() {
        const box = document.getElementById('gv-found');
        if (!box) return;
        try {
            _renderFound(await API.get('/api/geneva/found'));
        } catch (e) {
            box.innerHTML = `<div class="text-error">${esc(errText(e))}</div>`;
        }
    }

    const FOUND_CHIPS = 8;

    function _renderFound(res) {
        const box = document.getElementById('gv-found');
        if (!box || !res) return;
        const items = res.items || [];
        if (!items.length) {
            box.innerHTML = `<div class="text-muted">${esc(_tr('geneva.found.empty'))}</div>`;
            return;
        }
        box.innerHTML = items.map((r, i) => {
            const names = (r.services || []).map(x => x.name);
            const chips = names.slice(0, FOUND_CHIPS).map(n =>
                `<span class="badge badge-ghost">${esc(n)}</span>`).join(' ');
            const more = names.length > FOUND_CHIPS
                ? ` <span class="text-muted">${esc(_tr('geneva.found.more', { n: names.length - FOUND_CHIPS }))}</span>` : '';
            const targets = (r.targets || []).length
                ? `<div class="text-muted">${esc(_tr('geneva.found.search', { targets: r.targets.slice(0, 6).join(', ') }))}</div>` : '';
            const badges = [];
            if (r.auto) badges.push(`<span class="badge badge-success">${esc(_tr('geneva.found.auto', { n: names.length }))}</span>`);
            if (r.degraded) badges.push(`<span class="badge badge-warning">${esc(_tr('geneva.found.degraded', { n: r.degraded }))}</span>`);
            if ((r.targets || []).length) badges.push(`<span class="badge badge-info">${esc(_tr('geneva.found.manual'))}</span>`);
            if (r.working) badges.push(`<span class="badge badge-accent">${esc(_tr('geneva.found.working'))}</span>`);
            if (r.imported) badges.push(`<span class="badge badge-ghost">${esc(_tr('geneva.found.imported'))}</span>`);
            const fb = _finalBadge(r.final);
            if (fb) badges.push(fb.trim());
            const when = r.last ? `<span class="text-muted">${esc(_tr('geneva.found.last', { when: fmtDate(r.last) }))}</span>` : '';
            const fit = r.fitness !== null && r.fitness !== undefined
                ? `<span class="text-muted">${esc(_tr('geneva.found.fitness', { f: Math.round(r.fitness) }))}</span>` : '';
            const use = res.auto_enabled || r.working ? '' :
                `<button class="btn btn-ghost btn-sm" data-use="${esc(r.strategy)}">${esc(_tr('geneva.found.use'))}</button>`;
            return `<div class="gv-found-row">
                <div class="gv-found-head">${badges.join(' ')} ${fit} ${when}</div>
                <div class="gv-mono gv-found-strategy">${esc(r.strategy)}</div>
                ${chips ? `<div class="gv-found-chips">${chips}${more}</div>` : ''}
                ${targets}
                <div class="gv-actions">
                    <button class="btn btn-ghost btn-sm" data-copy="${i}">${esc(_tr('geneva.found.copy'))}</button>
                    ${use}
                    ${r.imported ? `<button class="btn btn-ghost btn-sm" data-forget="${i}">${esc(_tr('geneva.found.forget'))}</button>` : ''}
                </div>
            </div>`;
        }).join('');
        box.dataset.strategies = JSON.stringify(items.map(r => r.strategy));
    }

    async function _exportFound() {
        try {
            const doc = await API.get('/api/geneva/found/export');
            const data = typeof doc === 'string' ? doc : JSON.stringify(doc, null, 1);
            const blob = new Blob([data], { type: 'application/json' });
            const a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = 'geneva-strategies.json';
            document.body.appendChild(a);
            a.click();
            setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
        } catch (e) {
            Toast.error(errText(e));
        }
    }

    async function _importFound(file) {
        if (!file) return;
        if (file.size > 512 * 1024) {
            Toast.error(_tr('geneva.found.import_big'));
            return;
        }
        try {
            const text = await file.text();
            let data = text;
            try { data = JSON.parse(text); } catch (e) { data = text; }
            const res = await API.post('/api/geneva/found/import', { data });
            Toast.success(_tr('geneva.found.imported_n', { n: res.accepted, added: res.added }));
            if ((res.errors || []).length) Toast.info(res.errors.slice(0, 3).join('; '));
        } catch (e) {
            Toast.error(errText(e));
        }
        _loadFound();
    }

    async function _forgetImported(i) {
        const box = document.getElementById('gv-found');
        let list = [];
        try { list = JSON.parse((box && box.dataset.strategies) || '[]'); } catch (e) { list = []; }
        const strategy = list[Number(i)];
        if (!strategy) return;
        try {
            await API.post('/api/geneva/found/forget', { strategy });
        } catch (e) {
            Toast.error(errText(e));
        }
        _loadFound();
    }

    function _copyFound(i) {
        const box = document.getElementById('gv-found');
        let list = [];
        try { list = JSON.parse((box && box.dataset.strategies) || '[]'); } catch (e) { list = []; }
        const text = list[Number(i)];
        if (!text) return;
        if (typeof Clipboard !== 'undefined' && Clipboard.copyWithToast) {
            Clipboard.copyWithToast(text);
        } else if (navigator.clipboard) {
            navigator.clipboard.writeText(text).then(() => Toast.success(_tr('geneva.found.copied')));
        }
    }

    /* ───────── выбор движка ───────── */

    function _renderEngines(o) {
        const box = document.getElementById('gv-engines');
        if (!box || !o) return;
        const nf = o.nfqws2 || {}, ge = o.geneva || {};
        const tile = (id, title, active, running, lines) => `
            <div class="gv-engine ${active ? 'gv-engine-active' : ''}">
                <div class="gv-engine-head">
                    <span class="status-dot ${running ? 'status-ok' : 'status-off'}"></span>
                    <strong>${esc(title)}</strong>
                    ${active ? '<span class="badge badge-success">выбран</span>' : ''}
                </div>
                <div class="gv-engine-body">${lines.join('')}</div>
                ${active ? '' : `<button class="btn btn-primary btn-sm" data-switch="${id}">Обходить через ${esc(title)}</button>`}
            </div>`;
        const nfLines = [
            `<div>${nf.running ? 'Работает' : 'Остановлен'}</div>`,
            `<div class="text-muted">Стратегия: ${esc(nf.strategy_name || nf.strategy_id || 'не выбрана')}</div>`,
            `<div class="text-muted">Автозапуск: ${nf.autostart ? 'да' : 'нет'}</div>`,
        ];
        if (nf.scan_resume && nf.scan_resume.next_index) {
            const r = nf.scan_resume;
            nfLines.push(`<div class="text-muted">Прерванный подбор: ${esc(r.target)}, с ${r.next_index + 1}-й,
                найдено ${r.working_count} — <a href="#scan?tab=catalog">продолжить</a></div>`);
        }
        const s = ge.search || {};
        const geLines = [
            `<div>${!ge.installed ? 'Не установлен' : (ge.running ? 'Работает' : 'Остановлен')}</div>`,
            `<div class="text-muted gv-ellipsis" title="${esc(ge.strategy)}">Стратегия: ${ge.strategy ? `<span class="gv-mono">${esc(ge.strategy)}</span>` : 'не выбрана'}</div>`,
            `<div class="text-muted">Автозапуск: ${ge.autostart ? 'да' : 'нет'}</div>`,
        ];
        if (s.running) {
            geLines.push(`<div class="text-muted">Идёт подбор: ${s.kind === 'evolve' ? `поколение ${s.generation} из ${s.generations}` : 'проверка стратегий'} — <a href="#scan?tab=geneva">открыть</a></div>`);
        } else if (s.can_resume) {
            geLines.push(`<div class="text-muted">Подбор для ${esc(s.target)} прерван — <a href="#scan?tab=geneva">продолжить</a></div>`);
        }
        box.innerHTML = tile('nfqws2', 'nfqws2', o.active === 'nfqws2', nf.running, nfLines)
                      + tile('geneva', 'geneva_c', o.active === 'geneva', ge.running, geLines);
    }

    async function _switchEngine(target) {
        const name = target === 'geneva' ? 'geneva_c' : 'nfqws2';
        const other = target === 'geneva' ? 'nfqws2' : 'geneva_c';
        const ok = await Confirm.show('Переключить движок обхода',
            `Обход пойдёт через <strong>${name}</strong>. ${other} будет остановлен,
             его автозапуск выключен; стратегия и прогресс подбора ${other}
             сохранятся. На пару секунд обход пропадёт.`,
            { confirmLabel: 'Переключить' });
        if (!ok) return;
        try {
            let res;
            try {
                res = await API.post('/api/bypass/engine', { engine: target, start: true }, { timeout: 60000 });
            } catch (e) {
                if (e.data && e.data.error_code === 'no_strategy') {
                    const again = await Confirm.show('У geneva нет рабочей стратегии',
                        `${esc(e.data.error)}. Выбрать geneva движком без запуска? nfqws2
                         остановится, и обхода не будет, пока вы не выберете стратегию
                         в библиотеке или не найдёте её подбором.`,
                        { confirmLabel: 'Выбрать без запуска', danger: true });
                    if (!again) return;
                    res = await API.post('/api/bypass/engine', { engine: target, start: false }, { timeout: 60000 });
                } else {
                    throw e;
                }
            }
            if (res.warning) Toast.warning(res.warning);
            else if (res.started) Toast.success(`Обход идёт через ${name}`);
            else Toast.info(`${name} выбран движком, но не запущен — запустите его, когда будет стратегия`);
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    /* ───────── движок geneva ───────── */

    // Блок «версия + транспорт» под кнопкой установки. В состояниях
    // «не установлен»/«сломан» кнопка уже есть рядом — дополнительная
    // не нужна; в нормальном состоянии кнопка появляется только когда
    // выбран конкретный тег (без выбора ставить поверх той же версии
    // нечего).
    function _installExtrasHtml() {
        const btn = _detectMode === 'ok' && extras.selectedTag()
            ? '<button class="btn btn-primary btn-sm" data-action="install"'
              + ' style="margin-top:6px;">Установить выбранную</button>'
            : '';
        return extras.optionsHtml() + btn;
    }

    function _renderInstallExtras() {
        const el = document.getElementById('gv-install-extras');
        if (el) el.innerHTML = _installExtrasHtml();
    }

    function _renderDetect(d) {
        const el = document.getElementById('gv-detect');
        if (!el) return;
        if (!d.installed) {
            _detectMode = 'absent';
            el.innerHTML = `
                <div class="gv-note">
                    geneva_c не установлен. Сборка ставится из официального релиза
                    <a href="https://github.com/avatarDD/geneva_c/releases" target="_blank" rel="noopener">avatarDD/geneva_c</a>
                    с проверкой sha256.
                    <div id="gv-install-extras" style="margin:8px 0;">${_installExtrasHtml()}</div>
                    <button class="btn btn-primary btn-sm" data-action="install">Установить</button>
                </div>`;
            return;
        }
        const rel = d.release || {};
        // Бинарник есть, а версию узнать не удалось (на место движка
        // попал не тот файл, или он не запускается) — обновлять нечего,
        // нужно ставить заново. Без этой кнопки выхода из состояния не
        // было: «Обновить» появлялась только при известной версии.
        if (!d.version) {
            _detectMode = 'broken';
            const why = d.hint || 'версию узнать не удалось — бинарник не отвечает на «geneva version --json»';
            el.innerHTML = `<div class="gv-note">
                <div class="text-error" style="margin-bottom:6px;">${esc(why)}</div>
                <div class="text-muted" style="font-size:12px;margin-bottom:6px;">
                    <span class="gv-mono">${esc(d.binary)}</span></div>
                <div id="gv-install-extras" style="margin:8px 0;">${_installExtrasHtml()}</div>
                <button class="btn btn-primary btn-sm" data-action="install">Переустановить</button>
            </div>`;
            return;
        }
        _detectMode = 'ok';
        // «Обновить до X» всегда ставит X (последний релиз), даже если в
        // селекторе ниже выбран тег — иначе подпись кнопки врала бы.
        const update = rel.has_update
            ? `<button class="btn btn-primary btn-sm" data-action="install-latest">Обновить до ${esc(rel.latest)}</button>`
            : '';
        el.innerHTML = `<div class="text-muted gv-row" style="font-size:12px;margin-bottom:6px;">
            <span>geneva ${esc(d.version)} · ${esc(d.arch)} · ${esc(d.binary)}</span>
            ${update}</div>
            <div id="gv-install-extras" style="margin:8px 0;">${_installExtrasHtml()}</div>
            ${d.hint ? `<div class="text-error" style="font-size:12px;">${esc(d.hint)}</div>` : ''}`;
    }

    function _renderEngine(e, active, d) {
        const el = document.getElementById('gv-engine');
        if (!el) return;
        let cls = 'status-off', text = 'Остановлен';
        if (e.running) {
            cls = e.state === 'paused' ? 'status-error' : 'status-ok';
            text = e.state === 'paused' ? 'На паузе — пакеты идут без изменений' : 'Работает';
        }
        const st = e.stats || {};
        const verdict = e.running && st.verdict ? VERDICT[st.verdict] : null;
        const trees = (st.trees || []).map(t => `
            <tr><td>${t.dir === 'out' ? 'исходящие' : 'входящие'}</td>
                <td class="gv-mono">${esc(t.tree)}</td><td>${num(t.fired)}</td></tr>`).join('');
        const feed = (e.events || []).slice().reverse().map(ev => `
            <div class="gv-feed-${esc(ev.level)}"><span class="text-muted">${fmtTime(ev.ts)}</span> ${esc(ev.text)}</div>`).join('');
        el.innerHTML = `
            <div class="gv-row">
                <span class="status-dot ${cls}"></span><span>${text}</span>
                ${e.pid ? `<span class="text-muted">PID ${e.pid}</span>` : ''}
                ${e.uptime_ms ? `<span class="text-muted">${fmtUptime(e.uptime_ms)}</span>` : ''}
                ${e.firewall ? `<span class="text-muted">правила: ${esc(e.firewall)}</span>` : ''}
                <span class="text-muted">порты ${esc(e.ports)} / ${esc(e.proto)}</span>
            </div>
            ${active !== 'geneva' ? `<div class="form-hint">Сейчас обход идёт через nfqws2. Чтобы запустить geneva,
                выберите его в разделе <a href="#bypass">«Движок обхода»</a> — nfqws2 остановится.</div>` : ''}
            ${verdict ? `<div class="gv-verdict"><span class="status-dot ${verdict[0]}"></span>${esc(verdict[1])}</div>` : ''}
            ${e.running && st.pkts_out !== undefined ? `
            <div class="gv-stats">
                <div><span>${num(st.pkts_out)}</span>исходящих пакетов</div>
                <div><span>${num(st.pkts_in)}</span>входящих</div>
                <div><span>${num(st.triggered)}</span>сработала стратегия</div>
                <div><span>${num(st.modified)}</span>изменено</div>
                <div><span>${num(st.injected)}</span>отправлено доп. пакетов</div>
                <div><span>${num(st.dropped)}</span>отброшено</div>
                <div class="${st.errors ? 'gv-bad' : ''}"><span>${num(st.errors)}</span>ошибок</div>
            </div>` : ''}
            ${trees ? `<details class="expert-only" style="margin-top:8px;"><summary>Срабатывания деревьев</summary>
                <table class="table"><tr><th>Направление</th><th>Дерево</th><th>Сработало</th></tr>${trees}</table></details>` : ''}
            ${e.control_error ? `<div class="text-error" style="font-size:12px;">Управляющий сокет: ${esc(e.control_error)}</div>` : ''}
            ${feed ? `<div class="gv-feed">${feed}</div>` : ''}
        `;
        const input = document.getElementById('gv-strategy');
        if (input && document.activeElement !== input && !input.dataset.dirty) {
            input.value = e.strategy || '';
        }
        if (input && !input.dataset.bound) {
            input.dataset.bound = '1';
            input.addEventListener('input', () => { input.dataset.dirty = '1'; });
        }
        const startBtn = document.getElementById('gv-btn-start');
        const stopBtn = document.getElementById('gv-btn-stop');
        const pauseBtn = document.getElementById('gv-btn-pause');
        if (startBtn) {
            startBtn.disabled = !!e.running || !d.installed || active !== 'geneva';
            startBtn.title = active !== 'geneva' ? 'Сначала выберите geneva_c в разделе «Движок обхода»' : '';
        }
        if (stopBtn) stopBtn.disabled = !e.running;
        if (pauseBtn) {
            pauseBtn.disabled = !e.running;
            pauseBtn.textContent = e.state === 'paused' ? 'Снять с паузы' : 'Пауза';
        }
    }

    async function _engineAction(action) {
        try {
            const res = await API.post('/api/geneva/' + action, {}, { timeout: 30000 });
            const started = res.ready ? 'запущен' : 'запущен, правила ставятся';
            Toast.success(action === 'start' ? 'geneva ' + started
                        : action === 'restart' ? 'geneva перезапущен' + (res.ready ? '' : ', правила ставятся')
                        : 'geneva остановлен');
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    async function _togglePause() {
        const paused = _last && _last.engine && _last.engine.state === 'paused';
        try {
            await API.post(paused ? '/api/geneva/resume' : '/api/geneva/pause', {});
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    async function _setStrategy(strategy, source) {
        strategy = (strategy || '').trim();
        if (!strategy) {
            Toast.error('Стратегия пустая');
            return;
        }
        try {
            const res = await API.post('/api/geneva/strategy', { strategy, source });
            const input = document.getElementById('gv-strategy');
            if (input) { input.value = res.strategy; delete input.dataset.dirty; }
            Toast.success(res.applied_live ? 'Стратегия сохранена и уже работает' : 'Стратегия сохранена');
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    async function _loadLog() {
        const box = document.getElementById('gv-log-box');
        if (!box) return;
        const which = _last && _last.search && _last.search.running ? 'job' : 'run';
        try {
            const r = await API.get('/api/geneva/log?lines=200&which=' + which);
            const text = (r.lines || []).join('\n').trim();
            box.innerHTML = text ? `<pre class="usque-diagnostic">${esc(text)}</pre>`
                                 : '<div class="form-hint">Лог пуст.</div>';
        } catch (e) {
            box.innerHTML = `<div class="text-error">${esc(errText(e))}</div>`;
        }
    }

    async function _install(latest) {
        // Тело собирает InstallExtras: выбранный тег (пусто — последний
        // релиз) и транспорт скачивания, если он не «напрямую».
        // «Обновить до X» сбрасывает выбор тега: кнопка обещает X.
        if (latest) extras.onTagChange('');
        Toast.success('Скачиваю geneva из релиза…');
        try {
            const res = await API.post('/api/geneva/install', extras.installBody(), { timeout: 180000 });
            Toast.success('geneva установлен: ' + (res.version || res.tag || ''));
            if (res.restart_needed) {
                const ok = await Confirm.show('Перезапустить geneva?',
                    'Движок работает на прежней версии — новая заработает после перезапуска.',
                    { confirmLabel: 'Перезапустить' });
                if (ok) await _engineAction('restart');
            }
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
        _loadLibrary();
    }

    /* ───────── подбор ───────── */

    const SIZES = { quick: [20, 8], normal: [30, 15], deep: [60, 30] };

    function _toggleCustomSize() {
        const sel = document.getElementById('gv-size');
        if (!sel) return;
        const v = sel.value;
        document.querySelectorAll('.gv-custom-size').forEach(el => el.classList.toggle('hidden', v !== 'custom'));
    }

    function _searchParams() {
        const val = (id, dflt) => { const el = document.getElementById(id); return el ? el.value : dflt; };
        const size = val('gv-size', 'normal');
        let [population, generations] = SIZES[size] || [
            parseInt(val('gv-population'), 10) || 30,
            parseInt(val('gv-generations'), 10) || 15];
        const pause = document.getElementById('gv-pause');
        const z2row = document.getElementById('gv-zapret2-row');
        const z2 = document.getElementById('gv-zapret2');
        const out = {
            host: (val('gv-host', '') || '').trim(),
            probe: val('gv-probe', 'tls'),
            population, generations,
            workers: parseInt(val('gv-workers'), 10) || 1,
            pause_bypass: pause ? !!pause.checked : true,
            // скрытая строка (geneva_c 1.x) шлёт явное false: серверное
            // умолчание True не должно превращаться в предупреждение
            zapret2: !!(z2row && !z2row.classList.contains('hidden') &&
                        z2 && z2.checked),
            final_check: !!(document.getElementById('gv-final-check') || {}).checked,
        };
        // detect ещё не приходил: не шлём поле вовсе — сервер возьмёт
        // умолчание или сохранённый выбор, не записывая случайное «выкл»
        // (issue #501, окно до первого ответа статуса)
        if (!z2row || (z2row.classList.contains('hidden') && !((_last || {}).detect))) {
            delete out.zapret2;
        }
        return out;
    }

    async function _startSearch(resume) {
        let body;
        if (resume) {
            body = { resume: true };
        } else {
            body = _searchParams();
            if (!body.host) {
                Toast.error('Укажите заблокированный сайт');
                return;
            }
            const st = _last && _last.search;
            if (st && st.can_resume) {
                const ok = await Confirm.show('Начать новый подбор?',
                    `Сохранённый подбор для ${esc(st.target)} будет заменён новым
                     (найденные стратегии останутся в базе оценок).`,
                    { confirmLabel: 'Начать заново', danger: true });
                if (!ok) return;
            }
        }
        try {
            const res = await API.post('/api/geneva/search/start', body, { timeout: 60000 });
            Toast.success(resume ? 'Подбор продолжен' : 'Подбор запущен');
            if (res.paused_engine) {
                Toast.success(`Обход через ${res.paused_engine} приостановлен на время подбора`);
            }
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    async function _extendSearch() {
        // Законченный поиск продлевается на столько же поколений, сколько
        // в пресете «быстро», — без новых вопросов к пользователю.
        try {
            await API.post('/api/geneva/search/start', { resume: true, more_generations: SIZES.quick[1] }, { timeout: 60000 });
            Toast.success(`Подбор продлён на ${SIZES.quick[1]} поколений`);
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    async function _stopSearch() {
        try {
            const res = await API.post('/api/geneva/search/stop', {}, { timeout: 60000 });
            Toast.success(res.can_resume ? 'Подбор остановлен — продолжить можно позже' : 'Остановлено');
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    async function _forgetSearch() {
        const ok = await Confirm.show('Забыть сохранённый подбор?',
            'Продолжить его будет нельзя. База оценок (найденные стратегии) останется.',
            { confirmLabel: 'Забыть', danger: true });
        if (!ok) return;
        try {
            await API.post('/api/geneva/search/forget', {});
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    function _fitnessBadge(f) {
        if (f === undefined || f === null) return '<span class="badge badge-muted">—</span>';
        return Number(f) > 0 ? `<span class="badge badge-success">${esc(f)} · работает</span>`
                             : `<span class="badge badge-danger">${esc(f)}</span>`;
    }

    function _renderSearch(s, auto) {
        const box = document.getElementById('gv-search');
        if (!box) return;
        const fc = document.getElementById('gv-final-check');
        if (fc && !fc.onchange) fc.onchange = () => { fc.dataset.touched = '1'; };
        if (fc && auto && typeof auto.final_check === 'boolean' && !fc.dataset.touched) {
            fc.checked = auto.final_check;
        }
        const others = (auto && auto.running ? (auto.searches || []) : []).filter(x => x.running);
        const otherList = others.length ? `<div class="gv-other-searches"><h4 style="margin:12px 0 4px;">${esc(_tr('geneva.auto.others', { n: others.length }))}</h4>
            <ul>${others.map(x => `<li>${esc(x.name || x.key)}: <span class="text-muted">${esc(_searchLine(x) || _tr('geneva.auto.phase.searching'))}</span></li>`).join('')}</ul></div>` : '';
        const p = s.params || {};
        if (!_formFilled && p.host && document.getElementById('gv-host')) {
            _formFilled = true;
            document.getElementById('gv-host').value = p.host;
            document.getElementById('gv-probe').value = p.probe || 'tls';
            const size = Object.keys(SIZES).find(k => SIZES[k][0] === p.population && SIZES[k][1] === p.generations);
            document.getElementById('gv-size').value = size || 'custom';
            document.getElementById('gv-population').value = p.population || 30;
            document.getElementById('gv-generations').value = p.generations || 15;
            document.getElementById('gv-workers').value = p.workers || 1;
            _toggleCustomSize();
        }
        const running = !!s.running;
        const show = (id, on) => { const el = document.getElementById(id); if (el) el.classList.toggle('hidden', !on); };
        show('gv-btn-search-stop', running);
        show('gv-btn-resume', !running && s.can_resume);
        show('gv-btn-extend', !running && s.can_extend);
        show('gv-btn-forget', !running && (s.can_resume || ['done', 'stopped', 'interrupted', 'not_blocked', 'error'].includes(s.status)));
        const startBtn = document.getElementById('gv-btn-search');
        if (startBtn) startBtn.disabled = running;
        if (!s.status || s.status === 'idle') {
            box.innerHTML = otherList;
            return;
        }
        const kind = s.kind === 'eval' ? 'Проверка стратегий' : 'Подбор';
        const pct = Math.max(0, Math.min(100, s.percent || 0));
        const progress = s.kind === 'eval'
            ? `проверено ${s.done || 0} из ${s.total || 0}`
            : `поколение ${Math.max(0, s.generation)} из ${s.generations}`;
        const baseline = s.baseline ? (s.baseline.blocked
            ? `<div class="text-muted">Без обхода сайт заблокирован: ${esc(s.baseline.outcome)} — ищем стратегию.</div>`
            : '<div class="text-error">Без обхода сайт открывается — подбирать нечего.</div>') : '';
        const best = s.best ? `<div style="margin-top:6px;">Лучшая пока: ${_fitnessBadge(s.best_fitness)}
                <code class="gv-mono">${esc(s.best)}</code></div>` : '';
        const feed = (s.events || []).slice().reverse().map(ev => `
            <div class="gv-feed-${esc(ev.level)}"><span class="text-muted">${fmtTime(ev.ts)}</span> ${esc(ev.text)}</div>`).join('');
        const evals = (s.evals || []).slice().reverse().slice(0, 10).map(ev => `
            <tr><td>${_fitnessBadge(ev.fitness)}</td><td>${esc(ev.outcome_text)}</td>
                <td class="gv-mono gv-ellipsis" title="${esc(ev.strategy)}">${esc(ev.strategy)}</td></tr>`).join('');
        const fin = s.final || {};
        const verdicts = fin.items || {};
        const results = (s.results || []).filter(r => r.strategy).map(r => `
            <tr><td>${_fitnessBadge(r.avg_fitness)}${_finalBadge(verdicts[r.strategy])}</td><td>${num(r.runs)}</td>
                <td class="gv-mono gv-ellipsis" title="${esc(r.strategy)}">${esc(r.strategy)}</td>
                <td>${Number(r.avg_fitness) > 0 ? `<button class="btn btn-ghost btn-sm" data-use="${esc(r.strategy)}">Сделать рабочей</button>` : ''}</td></tr>`).join('');
        box.innerHTML = `
            <div class="gv-search-head">
                <strong>${kind}: ${esc(STATUS_TEXT[s.status] || s.status)}</strong>
                <span class="text-muted">${esc(s.target)} · начат ${fmtDate(s.started_at)}</span>
            </div>
            <div class="diag-progress" style="margin:8px 0;">
                <div class="diag-progress-track"><div class="diag-progress-bar" style="width:${pct}%"></div></div>
                <div class="diag-progress-text">${progress} (${pct}%)</div>
            </div>
            ${baseline}
            ${s.paused_engine && running ? `<div class="text-muted">Обход через ${esc(s.paused_engine)} приостановлен и вернётся после подбора.</div>` : ''}
            ${s.status === 'error' ? `<div class="text-error">${esc(s.error || s.exit_text)}</div>` : ''}
            ${best}
            ${fin.status === 'running' ? `<div class="text-muted">${esc(_tr('geneva.final.running', { n: (fin.strategies || []).length }))}</div>` : ''}
            ${fin.status === 'interrupted' ? `<div class="text-muted">${esc(_tr('geneva.final.interrupted'))}</div>` : ''}
            ${results ? `<h4 style="margin:12px 0 4px;">Найдено</h4>
                <table class="table"><tr><th>Фитнес</th><th>Оценок</th><th>Стратегия</th><th></th></tr>${results}</table>
                <div class="form-hint">Фитнес больше нуля — сайт открылся; чем выше, тем короче и надёжнее стратегия.</div>` : ''}
            ${evals ? `<details ${running ? 'open' : ''} style="margin-top:8px;"><summary>Последние проверки</summary>
                <table class="table"><tr><th>Фитнес</th><th>Исход</th><th>Стратегия</th></tr>${evals}</table></details>` : ''}
            ${feed ? `<div class="gv-feed">${feed}</div>` : ''}
            ${otherList}
        `;
    }

    /** Вердикт итоговой проверки у найденной стратегии. */
    function _finalBadge(v) {
        if (!v || v.ok === undefined || v.ok === null) return '';
        const cls = v.ok ? 'badge-success' : 'badge-danger';
        const text = _tr(v.ok ? 'geneva.final.ok' : 'geneva.final.failed');
        return ` <span class="badge ${cls}" title="${esc(v.detail || '')}">${esc(text)}</span>`;
    }

    /* ───────── библиотека ───────── */

    async function _loadLibrary() {
        const box = document.getElementById('gv-library');
        try {
            const res = await API.get('/api/geneva/library');
            _library = res.items || [];
        } catch (e) {
            _library = [];
            if (box) box.innerHTML = `<div class="text-muted">${esc(errText(e))}</div>`;
            return;
        }
        const fill = (id, key) => {
            const sel = document.getElementById(id);
            if (!sel) return;
            const values = [...new Set(_library.map(i => i[key]).filter(Boolean))].sort();
            sel.innerHTML = sel.options[0].outerHTML + values.map(v => `<option value="${esc(v)}">${esc(v)}</option>`).join('');
        };
        fill('gv-lib-country', 'country');
        fill('gv-lib-test', 'test');
        _renderLibrary();
    }

    function _renderLibrary() {
        const box = document.getElementById('gv-library');
        if (!box) return;
        const country = (document.getElementById('gv-lib-country') || {}).value || '';
        const test = (document.getElementById('gv-lib-test') || {}).value || '';
        const items = _library.filter(i => (!country || i.country === country) && (!test || i.test === test))
                              .sort((a, b) => (b.rate || 0) - (a.rate || 0));
        if (!items.length) {
            box.innerHTML = '<div class="text-muted">Нет стратегий (geneva не установлен или фильтр пуст).</div>';
            return;
        }
        box.innerHTML = `<div class="gv-scroll"><table class="table">
            <tr><th class="gv-col-pick"></th><th>Успех</th><th>Где</th><th>Описание</th><th>Стратегия</th><th></th></tr>
            ${items.map(i => `
                <tr><td class="gv-col-pick">${i.server_side ? '' : `<input type="checkbox" class="gv-lib-pick" value="${esc(i.strategy)}">`}</td>
                    <td style="white-space:nowrap;">${i.rate == null ? '—' : esc(i.rate) + '%'}</td>
                    <td>${esc(i.country)} / ${esc(i.test)}${i.server_side ? ' <span class="badge badge-muted">server-side</span>' : ''}${i.ext ? ' <span class="badge badge-ghost" title="x-действия zapret2: нужен geneva_c 2.0 с --ext">ext</span>' : ''}</td>
                    <td>${esc(i.description)}</td>
                    <td class="gv-mono gv-ellipsis" title="${esc(i.strategy)}">${esc(i.strategy)}</td>
                    <td>${i.server_side ? '' : `<button class="btn btn-ghost btn-sm" data-use-lib="${esc(i.strategy)}">Сделать рабочей</button>`}</td></tr>`).join('')}
        </table></div>
        <div class="form-hint">server-side — стратегии для сервера, на роутере клиента они не помогают.</div>`;
    }

    async function _evalSelected() {
        const picked = [...document.querySelectorAll('.gv-lib-pick:checked')].map(el => el.value);
        if (!picked.length) {
            Toast.error('Отметьте стратегии в таблице');
            return;
        }
        const params = _searchParams();
        const libHost = document.getElementById('gv-lib-host');
        if (libHost && libHost.value.trim()) params.host = libHost.value.trim();
        if (!params.host) {
            Toast.error('Укажите заблокированный сайт');
            return;
        }
        delete params.population;
        delete params.generations;
        try {
            const res = await API.post('/api/geneva/eval', Object.assign({ strategies: picked }, params), { timeout: 60000 });
            Toast.success('Проверяю ' + picked.length + ' стратегий' +
                          (res.paused_engine ? '; обход приостановлен на время проверки' : ''));
        } catch (e) {
            Toast.error(errText(e));
        }
        _refresh();
    }

    /* ───────── настройки ───────── */

    async function _loadConfig() {
        try {
            const c = await API.get('/api/geneva/config');
            const set = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
            set('gv-ports', c.ports || '80,443');
            set('gv-proto', c.proto || 'tcp');
            set('gv-iface', c.iface || '');
            set('gv-firewall', c.firewall || 'auto');
            set('gv-first', c.first || 0);
            set('gv-loglevel', c.log_level || 'info');
            const auto = document.getElementById('gv-autostart');
            if (auto) auto.checked = !!c.autostart;
            const s = c.search || {};
            if (!_formFilled && s.host) {
                set('gv-host', s.host);
                set('gv-probe', s.probe || 'tls');
            }
            const libHost = document.getElementById('gv-lib-host');
            if (libHost && !libHost.value && s.host) libHost.value = s.host;
            const pause = document.getElementById('gv-pause');
            if (pause && s.pause_bypass === false) pause.checked = false;
            const z2 = document.getElementById('gv-zapret2');
            // сохранённое «выключено» уважаем: галка по умолчанию
            // включена, но осознанный выбор пользователя важнее
            if (z2 && typeof s.zapret2 === 'boolean') z2.checked = s.zapret2;
            _renderZapret2Row(((_last || {}).detect || {}).ext);
            _settingsFilled = true;
        } catch (_) { /* форма останется с умолчаниями */ }
    }

    async function _saveSettings() {
        const val = id => (document.getElementById(id) || {}).value;
        const body = {
            ports: val('gv-ports'), proto: val('gv-proto'), iface: val('gv-iface'),
            firewall: val('gv-firewall'), first: parseInt(val('gv-first'), 10) || 0,
            log_level: val('gv-loglevel'),
            autostart: !!document.getElementById('gv-autostart').checked,
        };
        try {
            const res = await API.put('/api/geneva/config', body);
            if (res.restart_needed) {
                const ok = await Confirm.show('Перезапустить geneva?',
                    'Порты и прочие параметры движок подхватит только после перезапуска.',
                    { confirmLabel: 'Перезапустить' });
                if (ok) await _engineAction('restart');
            } else {
                Toast.success('Настройки сохранены');
            }
        } catch (e) {
            Toast.error(errText(e));
        }
    }

    /* ───────── кнопки в таблицах ───────── */

    async function _delegatedClick(ev) {
        const t = ev.target.closest('button');
        if (!t) return;
        if (t.dataset.switch) return _switchEngine(t.dataset.switch);
        if (t.dataset.autoReset) return _autoReset(t.dataset.autoReset);
        if (t.dataset.autoAct) return _autoAct(t.dataset.autoAct, t.dataset.key);
        if (t.dataset.action === 'auto-lists') return _saveAutoLists();
        if (t.dataset.action === 'auto-workers-tune') return _tuneAutoWorkers();
        if (t.dataset.copy !== undefined) return _copyFound(t.dataset.copy);
        if (t.dataset.forget !== undefined) return _forgetImported(t.dataset.forget);
        if (t.dataset.action === 'found-export') return _exportFound();
        if (t.dataset.action === 'auto-settings') return _saveAutoSettings();
        if (t.dataset.action === 'found-import') {
            const f = document.getElementById('gv-found-file');
            if (f) f.click();
            return;
        }
        if (t.dataset.action === 'install') return _install();
        if (t.dataset.action === 'install-latest') return _install(true);
        if (t.dataset.use) return _setStrategy(t.dataset.use, 'search');
        if (t.dataset.useLib) return _setStrategy(t.dataset.useLib, 'library');
    }

    return { render, destroy, extras };
})();

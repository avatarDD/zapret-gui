# CoderManual — руководство разработчика zapret-gui

Документ для тех, кто будет дорабатывать проект. Цель — чтобы новый
разработчик за полчаса понял, **что где лежит, как это работает и куда
добавлять новое**. Пользовательская документация — в [README.md](README.md).

---

## Содержание

1. [Стек и принципы](#1-стек-и-принципы)
2. [Архитектура в целом](#2-архитектура-в-целом)
3. [Структура репозитория](#3-структура-репозитория)
4. [Точка входа `app.py`](#4-точка-входа-apppy)
5. [Backend: `core/` по доменам](#5-backend-core-по-доменам)
6. [Backend: `api/` и REST](#6-backend-api-и-rest)
7. [Frontend: `web/` и SPA](#7-frontend-web-и-spa)
8. [Фоновые воркеры](#8-фоновые-воркеры)
9. [Конфигурация (`settings.json`)](#9-конфигурация-settingsjson)
10. [Платформенная абстракция](#10-платформенная-абстракция)
11. [Сборка, пакеты, релиз](#11-сборка-пакеты-релиз)
12. [Тесты и линт](#12-тесты-и-линт)
13. [Соглашения и «куда добавить X»](#13-соглашения-и-куда-добавить-x)

---

## 1. Стек и принципы

| Слой | Технология |
|------|------------|
| Бэкенд | Python 3.11+, [Bottle](https://bottlepy.org/) (микро-WSGI) |
| WSGI-сервер | свой `ThreadedWSGIServer` (многопоточный, ради SSE + параллельных API) |
| Фронтенд | vanilla JS (без сборки/фреймворков), hash-роутинг SPA, CSS-переменные |
| Хранилище | один JSON `settings.json` + файлы конфигов движков на диске |
| Зависимости | только `bottle`, встроен в репо (`vendor/bottle.py` — фолбэк, когда нет системного; см. `core/bottle_vendor.py`); опц. `pyyaml` — есть собственный YAML-fallback |

**Принципы, которые стоит сохранять:**

- **Минимум зависимостей.** Код едет на роутере с `python3-light`. Никаких
  тяжёлых пакетов; HTTP — через `urllib`, не `requests`.
- **Логи в RAM.** `collections.deque(maxlen=…)` — на flash не пишем
  (экономим ресурс памяти роутера).
- **Singleton-менеджеры.** `get_xxx_manager()` — thread-safe ленивые
  синглтоны. Состояние процессов/конфигов — в одном месте.
- **Чистые функции отделены от I/O.** Парсеры, классификаторы, decide-
  логика тестируются без сети/диска (см. `evaluate_conflicts`,
  `merge_preserving_manual`, `failover.decide`, `parse_*`).
- **Идемпотентность firewall.** Все правила — в своих цепочках/таблицах,
  применяются и снимаются без дублей.
- **Кроссплатформенность через абстракцию.** Архитектурно-зависим только
  бинарник; пути/init-скрипты/firewall выбираются по детекту платформы.

---

## 2. Архитектура в целом

```
            Браузер (SPA, web/)
                  │  HTTP/JSON + SSE
                  ▼
        app.py  →  Bottle app  →  api/*.register(app)   (REST-роуты)
                                      │
                                      ▼
                                  core/*               (бизнес-логика,
                                  ├─ менеджеры          синглтоны)
                                  ├─ unified/           (единый слой)
                                  ├─ routing/           (selective routing)
                                  ├─ testers/           (сетевые пробы)
                                  ├─ ndms/              (Keenetic RCI)
                                  └─ connectivity/      (матрица/трафик)
                                      │
                  ┌───────────────────┼────────────────────┐
                  ▼                   ▼                    ▼
            процессы            firewall/ip(6)tables   settings.json
        (nfqws2, sing-box,       / nftables / ipset    + конфиги движков
         mihomo, awg-go)         / dnsmasq             на диске
```

- **`api/*`** — тонкий слой: разбор запроса → вызов `core/*` → JSON. Без
  бизнес-логики.
- **`core/*`** — вся логика. Менеджеры запускают/останавливают процессы,
  пишут конфиги, дёргают firewall.
- **Фоновые потоки** (refreshers/monitors/watchdog) живут внутри `core/*`
  синглтонов и переживают перезагрузку страницы (но не процесса —
  поднимаются заново при старте `app.py`).

---

## 3. Структура репозитория

```
zapret-gui/
├── app.py                  # точка входа: web-режим, CLI, boot-хуки
├── Makefile                # сборка пакетов, lint, release
├── install.sh / uninstall.sh
├── README.md               # руководство пользователя
├── CoderManual.md          # этот файл
├── CHANGELOG.md / TODO.md
├── AGENTS.md               # инструкции для AI-агентов + индекс скилов
├── GEMINI.md               # указатель на AGENTS.md (Gemini CLI)
│
├── .claude/skills/         # предметные справочники (скилы), см. §3.1
├── .cursor/rules/          # указатель на AGENTS.md (Cursor)
├── docs/skills.json        # машиночитаемый индекс скилов
├── docs/geneva-auto-queues.md # «Авто»: очереди, группы и профили (лимит 8 и как его сняли)
├── tools/gen_agent_index.py # генератор всего перечисленного выше
│
├── api/                    # REST-роуты (Bottle), по одному файлу на домен
├── core/                   # бизнес-логика
│   ├── unified/            # единый слой «назначение → метод»
│   ├── routing/            # selective routing (cidr/domain/device/dscp)
│   ├── testers/            # сетевые тестеры (TLS/TCP/QUIC/STUN/DPI)
│   ├── ndms/               # Keenetic RCI (интерфейсы, политики хостов)
│   ├── connectivity/       # матрица связности + traffic-серии (RAM)
│   └── mcp/                # MCP-сервер: реестр инструментов, разрешения
│       └── tools/          #   сами инструменты, по модулю на домен
│
├── web/                    # фронтенд (SPA)
│   ├── index.html
│   ├── css/
│   └── js/
│       ├── pages/          # страницы (IIFE-модули render()/destroy())
│       ├── components/     # sidebar, toast, list_ui, sparkline, help,
│       │                   #   setup_ui, proxy_table, expert, transport_select, theme
│       └── utils/          # autocomplete, debounce, syntax-подсветка, nfqws2_lint
│
├── catalogs/               # INI-каталоги стратегий (basic/advanced/direct/builtin)
├── config/                 # builtin-стратегии (JSON) + categories.json
├── data/                   # bundled-данные (domains.txt, tcp_targets.json)
├── packaging/              # сборка ipk (entware/ + openwrt/)
├── tests/                  # 95 файлов unittest (+ _wsgi_client харнесс)
└── .github/workflows/      # release.yml, build-awg-binaries.yml,
                            #   build-singbox-binaries.yml
```

### 3.1 Скилы — предметные справочники по движкам

В `.claude/skills/<имя>/SKILL.md` лежат плотные справочники по каждому
внешнему движку: nfqws2/zapret2, sing-box, mihomo, AmneziaWG, MASQUE/usque,
Opera Proxy, Telegram-туннель. Это не обзоры, а рабочие спецификации —
точные CLI-флаги, форматы конфигов, инварианты, типовые причины «не
работает», плюс привязка к нашим модулям в `core/`.

**Источник правды у скила — апстрим** (`bol-van/zapret2`,
`sagernet/sing-box`, `MetaCubeX/mihomo`, …). Если апстрим ушёл вперёд —
правим скил, а не подгоняем код под устаревший текст.

Каталог `.claude/` подхватывает сам Claude Code. Чтобы скилы видели и
остальные агенты (Codex, Cursor, Copilot, Gemini CLI, Aider, Zed …),
`tools/gen_agent_index.py` раскладывает индекс по их точкам входа:
`AGENTS.md` (кросс-инструментальный стандарт и единственный файл с
содержательным текстом), `GEMINI.md`, `.github/copilot-instructions.md`,
`.cursor/rules/zapret-gui.mdc`, `docs/skills.json`. Дублируется только
список скилов, не их содержимое.

```sh
python3 tools/gen_agent_index.py           # после добавления/правки скила
python3 tools/gen_agent_index.py --check   # проверить синхронность
```

Синхронность стережёт `tests/test_agent_skill_index.py`. Ручной текст в
`AGENTS.md` вне маркеров `BEGIN/END GENERATED SKILL INDEX` переживает
перегенерацию.

### 3.2 Апстримы: `docs/upstream.json` и сверка

Проект зависит от девяти чужих репозиториев — движки (zapret2, sing-box,
mihomo, amneziawg, usque, opera-proxy, tg-ws-proxy-go) и источник каталогов
стратегий (`youtubediscord/zapret`). Их версии не видны из кода: скил
nfqws2 три месяца описывал zapret2 0.9.5.2, пока апстрим ушёл на 1.0.4, а
bundled core-lua отставала на релиз и **перезаписывала пользователю более
свежие файлы**. Ни один тест этого не ловил — сравнивать было не с чем.

`docs/upstream.json` — единственное место, где записано, чему мы
соответствуем: репозиторий, сверенная версия (`pinned`), дата сверки, скил,
vendored-файлы с sha256, отслеживаемые пути в дереве.

```sh
make upstream            # + опрос апстримов, нужна сеть
make upstream-offline    # только локальные сверки (идёт в тестах)
```

Проверяются **две разные вещи**:

| | |
|---|---|
| **offline** (`tests/test_upstream_manifest.py`) | vendored-файлы совпадают с sha256; скилы и спеки упоминают ту же версию, что манифест; манифест согласован; каждый скил привязан к апстриму |
| **online** (`.github/workflows/check-upstream.yml`, еженедельно) | последний релиз апстрима новее `pinned`? для `kind=branch` — на месте ли пути, от которых мы зависим? |

Версии апстримов берутся через `git ls-remote --tags`, а не GitHub REST API:
не нужен токен, нет rate-limit. Сравнение **числовое** — лексикографически
`v1.9.7` больше `v1.13.0`, и сторож молчал бы вечно.

Когда апстрим ушёл вперёд, workflow заводит (и потом сам закрывает) issue
с меткой `upstream-drift`. Порядок работы по ней:

1. прочитать changelog между `pinned` и `latest` — важен не номер, а
   изменившаяся семантика;
2. синхронизировать vendored-файлы, пересчитать sha256;
3. **обновить скил** — он источник правды для всех агентов, устаревший
   скил хуже отсутствующего;
4. обновить `pinned` и `verified_at`.

`pinned: null` — базовой версии ещё нет. Это долг, а не регресс: сборку не
валит, но в отчёте видно.

### 3.3 Lua-расширения и их сверка с ядром

В `import/lua/` лежат два разных класса файлов:

- **дословные копии релиза zapret2** (`zapret-lib`, `zapret-antidpi`,
  `zapret-auto`, `zapret-obfs`, `zapret-pcap`, `zapret-tests`) — правятся
  **только** синхронизацией с апстримом, запиннены по sha256;
- **наши расширения** (`custom_funcs.lua`, `zapret-multishake.lua`,
  companion'ы оркестратора, `z2k-*`, …) — их пишем мы.

Наши расширения вызывают функции ядра и C-функции nfqws2. В Lua вызов
несуществующего глобала — не ошибка загрузки, а падение на конкретном
пакете: стратегия молча не работает, а `--intercept=0` этого не видит
(он проверяет только `lua-init`). Так каталоги полгода предлагали
`discord_timestamp_travel`, звавшую несуществующую `bitright()` вместо
`bitrshift()`.

`tests/test_lua_symbols_resolve.py` резолвит каждый вызов в наших файлах
против определений бандла, C-функций nfqws2 и стандартной библиотеки.
Список исключений там самоочищающийся: отдельный тест падает, если
исключение стало ненужным, — иначе allowlist со временем замаскировал бы
настоящие опечатки.

---

## 4. Точка входа `app.py`

`app.py` делает три вещи:

1. **Различает режим.** Если в argv есть CLI-подкоманда
   (`status`/`nfqws`/`strategy`/`singbox`/`mihomo`) — уходит в
   `core/cli.py`. Иначе — web-режим.
2. **Спец-флаги** (вызываются init-скриптами при загрузке/остановке
   системы, не пользователем):
   - `--apply-awg-autostart` / `--stop-awg-autostart`
   - `--apply-singbox-transparent` / `--remove-singbox-transparent`
   - `--config <dir>` — каталог `settings.json` (по умолчанию
     `/opt/etc/zapret-gui`).
3. **Web-режим** (`--host`, `--port`, `--debug`): создаёт Bottle-app,
   вызывает `api.register_routes(app)`, поднимает `ThreadedWSGIServer` и
   выполняет **boot-хуки**:
   - применить сохранённую стратегию nfqws2 (для платформ без отдельного
     init);
   - мигрировать legacy-правила routing → единый слой
     (`unified.migration.migrate_on_boot`, идемпотентно);
   - поднять AWG-автозапуск;
   - запустить мониторинг единого слоя (`unified.monitor`);
   - реконфигурировать фоновые обновлятели подписок
     (`subscription_manager`), пула (`server_pool`) и курируемых списков
     (`list_updater`);
   - поднять watchdog'и AWG и sing-box и healthcheck-демон (каждый — no-op,
     если выключен в настройках).

> Добавляешь новый фоновый воркер? Зарегистрируй его `reconfigure()` в
> boot-хуках `app.py`, иначе автообновление не переживёт рестарт GUI.

**Гейт безопасности** (`before_request` в `app.py`) проверяет каждый
запрос в таком порядке:

1. **`Host`** — `core/host_guard.host_allowed`: IP-литерал, `localhost`,
   имя из `gui.allowed_hosts` (`"*"` — выключить) или хост из
   `gui.cors_origins`; иначе `403`. Это защита от DNS-rebinding: при
   rebinding `Origin` и `Host` совпадают, и проверка `Origin` его не
   ловит;
2. врезка MCP: верный Bearer-токен на `/api/mcp*` (кроме
   `/api/mcp/ui/*`) проходит дальше мимо Basic-авторизации GUI;
3. CSRF: мутирующий запрос с чужим `Origin` — `403`;
4. Basic-авторизация, если `gui.auth_enabled` и пароль задан.
   Сравнение секретов — `core.mcp.auth.secret_equal` (по байтам: на str
   с не-ASCII `hmac.compare_digest` бросает `TypeError`).

---

## 5. Backend: `core/` по доменам

### 5.1 Инфраструктура / ядро

| Модуль | Назначение |
|--------|-----------|
| `config_manager.py` | Менеджер `settings.json`: `get/set/save/load`, deep-merge дефолтов, миграции legacy-путей. Синглтон `get_config_manager()`. |
| `log_buffer.py` | Кольцевой буфер логов в RAM (`deque`) + SSE-стрим. `log.info/success/warning/error(msg, source=…)`. |
| `version.py` | Единый источник версии `GUI_VERSION`. |
| `system_info.py` | Инфо о роутере (uptime, RAM, arch). |
| `binary_installer.py` | Общая загрузка/проверка sha/распаковка бинарников + зеркало (`ZAPRET_GUI_MIRROR`/`install.mirror`/`file://`) + retry + выбор версии (`list_releases`) + локальный файл. База для всех установщиков. |
| `ext_binary_installer.py` | Установщик «внешних» движков, которые мы собираем сами или ставим пакетом: `BINARIES` (usque, opera-proxy, оба движка Telegram) — релиз-префиксы, sha256 из `manifest.json`, opkg/apk, запасные источники. |
| `platform_dirs.py` | Пути под платформу (Entware `/opt` vs OpenWrt/Linux) — единый источник для всех менеджеров. |
| `kmod_manager.py` | Модули ядра (`nfnetlink_queue`, `xt_*`, `tun`) — детект и загрузка. |
| `update_checker.py` | Проверка обновлений ВСЕХ движков за один проход + фоновой демон по расписанию. Обновление предлагается только для установленного. |
| `flash_wear.py` | Износ постоянной памяти и объём записи: носители по `/proc/mounts` (loop-оверлей OpenWrt → eMMC), износ eMMC (`life_time`/`pre_eol_info`), UBI (`max_ec`, плохие блоки — оценка), SMART; учёт записи по `/proc/diskstats` в корзины дней (чистые `account`/`summarize`, сброс базы по `boot_id`), «кто пишет» по `/proc/<pid>/io`. Синглтон `get_flash_stats()`: замер раз в минуту в `/tmp`, на flash — раз в `flash.stats_flush_hours` и в `stop()`. Ввод-вывод через `root` — тесты подменяют `/proc` и `/sys`. |
| `flash_saver.py` | Рычаги «ОЗУ вместо flash» (секция `flash` + `logging.persist_critical` + `history.enabled`), профили `PRESETS`, `apply()` — `vm.dirty_*`, `noatime`, ext4 `commit=` (откатывает только своё, что применено — в `/tmp`), дескриптор `RamLogDir` для `log_dir` платформ Keenetic, `counters_flush_sec()` для `proxy_traffic`, подсказки `hints()` (своп, журнал OpenWrt в файл) и обратимые `action()`. |
| `system_control.py` | Перезапуск GUI и перезагрузка роутера (отложенно, в отвязанном процессе; на Keenetic — через `ndmc`). |
| `download_transport.py` | «Через что» качать (когда GitHub заблокирован напрямую): `direct`/`awg[:iface]`/`singbox[:cfg]`/`mihomo[:cfg]` → `urlopen_via`. Используется установщиками и рефрешерами. |
| `network_env.py` | Детект окружения: `router` (форвардим LAN) vs `pc` (одна NIC, заворачиваем только себя). Override `network.profile`. |
| `host_guard.py` | Белый список заголовка `Host` против DNS-rebinding (чистая функция; зовёт гейт `app.py`). |
| `safe_io.py` | Общие безопасные I/O: атомарная запись (`atomic_write_*`: temp→fsync→`os.replace`) и пр. Наблюдатели записи `add_write_observer(wants, callback)` — так история файлов видит каждое сохранение, не втягивая `core/*` в этот модуль. |
| `file_history.py` | История файлов: версии `settings.json`, своих стратегий, хостлистов и ipset'ов (`<config_dir>/history/`, gzip-объекты по sha256), действия `operation(label)`, сверка с диском (правки вне GUI), разница, откат версии, «отменить последнее», `restore_to(ts)`. Новое место записи отслеживаемых файлов — только через `safe_io.atomic_write_*`, удаление/переименование — `remove_file`/`rename_file`. Наблюдатель зовётся под замком `ConfigManager` — настройки читаются мимо замка (`_conf`). |
| `notify.py` | Уведомления в Telegram: `event(kind, text)` ставит в очередь (`notify-queue.json`, дедуп, предел, срок жизни) и будит поток-отправитель; ничего не бросает и не ждёт сети — звать можно откуда угодно (healthcheck, сторожа туннелей, safe_apply, update_checker). Виды событий — `EVENTS`, новый вид добавляется туда же и в дефолты `notify.events`. |
| `safe_apply.py` | «Применить с проверкой»: замер сайтов мониторинга до/после, ожидание подтверждения со сроком, откат (выбор стратегии в настройках — поштучно, прочие файлы действия — по истории) + перезапуск движка с прежними аргументами; рабочая точка и «Вернуть рабочее состояние» (из `settings.json` — только выбор стратегии). `start(since=, paths=)` — файлы, записанные вызывающим до старта, откат вернёт к `since`; пока сессия активна, сканер и замер по сетям не стартуют. Состояние — `safe-apply.json`, `recover()` при старте. |
| `known_good.py` | Рабочая точка туннелей и маршрутов: снимок `unified_routes` и текстов конфигов AWG/sing-box/mihomo (`<config_dir>/known-good.json`, 0600, файлы > 256 КБ не входят), фоновый `tick()` раз в минуту: изменился отпечаток — окно `known_good.window_sec`, затем `safe_apply.probe()` против пробы точки (`judge`): не потерялось — новая точка, потерялось — уведомление `known_good` и (при `auto_rollback`, раз на точку) `rollback()`. Пока лежит WAN или идёт safe_apply — не судит. API `/api/unified/known-good*`, MCP `known_good_*`. |
| `smart_detect.py` | Smart Detect: `submit(domain, list_id)` из `block_detector._maybe_auto_add` (при `smart_confirm`) ставит домен в очередь (`<config_dir>/smart-detect.json`), `process()` в такте детектора: повторная прямая проба → проба через метод маршрута списка (`via_iface`: TLS к адресу через сокет, привязанный к интерфейсу туннеля; при DNS-блокировке адрес — по DoH) → `named_lists.add_entries` регистрируемого домена → `notify.event(..., buttons=…)`. `undo/exclude(id)`. `clash_candidates()` — зависшие DIRECT-соединения Clash API (чистая `stalled_hosts`). |
| `registrable.py` | Регистрируемый домен по PSL (`data/public_suffix_list.dat`, MPL-2.0): `registrable(domain)`, чистая `parse_rules`. |
| `notify_bot.py` | Двусторонний бот: квитанции кнопок (`receipt`/`redeem`, RAM, 24 ч, одноразовые), `ACTIONS` (только обратимые: `smart_undo`, `smart_exclude`, `known_good_rollback`), `authorized` (чат + отправитель), команды `/status` (`api.status.dashboard_status` + `dashboard_brief`) и `/report` (`help_report`), долгий опрос `getUpdates` в своём потоке при `notify.telegram.interactive`. Кнопки к уведомлению — `notify.event(kind, text, buttons=[{text, action, arg}])`. |
| `happ_crypt4.py` | `happ://crypt4/…`: `is_crypt4`, `decrypt(value, secrets)` — base64(IV+шифротекст), AES-256/128-CBC с ключом SHA-256 секрета (свои ключи, затем `HappDefaultSalt`); AES-расшифровка своя (FIPS-197), без зависимостей. Зовётся из `subscription_manager` (URL и строки ответа). |
| `reachability.py` | «WAN упал / туннель сломан / зарубеж закрыт»: `classify` (чистая), `uplink()` — TCP по IP к отечественным и зарубежным адресам (кеш 20 с, «down» — два замера подряд без ответов), `hold_restart(source, target)` — сторож туннеля зовёт ПЕРЕД рестартом: True — WAN лежит, рестарт отложить; одно уведомление `wan` на пропажу и одно на возвращение. В тестах `_connect` подменён в `conftest.py`. |
| `quick_fix.py` | «Быстрый ремонт»: чистые `evaluate_clock/dns/uplink/default_route/resolv_conf`, `check(network)` (кеш 2 мин), `apply_fix("clock_sync"|"dns_restart")` под неблокирующим замком; `clock_problem()` — для сканера и предпосылок стратегий. API `/api/diagnostics/quick-fix`, MCP `quick_fix_check`/`quick_fix_apply`. |
| `autopick.py` | Автоподбор по мониторингу: `trigger(display, hosts)` из `healthcheck` на переходе «не открывается» → сканер (только в песочнице) → `suggest` (предложение в `autopick.json`) или `apply` (`safe_apply.start(auto_target=…)`: решает замер «после», без человека). Пределы: раз в `min_interval_h` на сайт, один прогон за раз; занятый движок или сканер — подбор откладывается (`pending()`), и `healthcheck` повторяет его на каждой следующей неудачной проверке, пока сайт лежит. |
| `backup.py` | Экспорт/импорт всей конфигурации в один JSON (настройки, стратегии, конфиги sing-box/mihomo, hostlist'ы, ipset'ы, пользовательские блобы в base64; встроенные не бэкапятся). |
| `teardown.py` | Снятие всех runtime-артефактов перед удалением. |
| `selfcheck.py` | Самодиагностика на устройстве: зависимости/движки/конфиг/сеть + прогон тестов. CLI: `python3 -m core.selfcheck`. |
| `gui_updater.py` | Самообновление GUI из GitHub (выбор версии + транспорт). Предупреждает о локальных правках кода (`local_code_changes`): обновление их затрёт. Выпуск с `SHA256SUMS` ставится его архивом `zapret-gui-linux.tar.gz` после `release_verify.decide`; перед заменой — копия кода `<app>.rollback-<ts>` и сторож `build_rollback_script` (GUI не ответил на `/api/ping` — откат, отметка `<app>.rollback-done`). |
| `shell_exec.py` | Исполнение команд для MCP: argv без оболочки по safe-списку и `sh -c` под `shell_full`, запреты с нормализацией команды, двухшаговое подтверждение, дедмен-свитч `guard` на диске, фоновые задачи. |
| `code_editor.py` | Самоправка модулей GUI на устройстве (MCP): границы каталога установки, staging (правка не попадает на диск до применения), слепок дерева на симлинках для настоящего `import`, снимки с манифестом, применение и откат, выгрузка локальных правок патчем. |
| `code_guard.py` | Сторож самоправки — **отдельный процесс, только stdlib, без единого нашего импорта**: ждёт тела `/api/status` после перезапуска и возвращает прежние файлы, если GUI не вернулся или правку не подтвердили за `commit_ttl_sec`. Запускается `python3 -m core.code_guard`. |
| `cli.py` | Диспетчер CLI-подкоманд. |

### 5.2 nfqws2 (обход DPI)

| Модуль | Назначение |
|--------|-----------|
| `nfqws_manager.py` | Менеджер процесса nfqws2: compose_command, start/stop/restart, PID-мониторинг. `compose_command` вырезает из аргументов стратегии опции, которыми владеет GUI (`strategy_lint.ENGINE_OWNED_OPTIONS`: `--user`/`--qnum`/`--fwmark`/`--pidfile`/`--writable`/`--debug=@файл`, `--hostlist-auto` вне каталогов списков), и добавляет `--writable`, если стратегия пишет pcap (`core/lua_capture.py`). Подхватывает и чужой процесс — поднятый автозапуском (его PID-файл `/var/run/zapret-nfqws.pid`, затем скан `/proc` по демонам); такой помечен `external` в статусе. PID-файл, источник журнала и каталог state.tsv — атрибуты класса (`PID_PATH`, `LOG_SOURCE`, `_state_dir`), чтобы песочница могла быть подклассом; процесс песочницы (`SANDBOX_PID_FILE`) из `_find_nfqws_pids` исключён — зачистка дублей его не убивает. |
| `nfqws_sandbox.py` | Песочница сканера: `NFQWSSandbox(NFQWSManager)` — второй nfqws2 на своей очереди (`queue_num()`), гасит только свой осиротевший процесс; `available()` — можно ли (SO_MARK, бэкенд firewall, `scan.isolated`). Правила — `FirewallManager.apply_sandbox_rules`/`remove_sandbox_rules`/`sandbox_rules_applied`, пометка проб — `probe_mark.marking`. |
| `nfqws_reload.py` | Горячая перезагрузка списков в живом nfqws2 (SIGHUP): движок читает `--hostlist`/`--ipset` один раз при старте, поэтому правка файла без сигнала ничего не меняет. |
| `nfqws_control.py` | Последовательность «firewall → движок → конфиг → автозапуск» одним кодом для UI, CLI и MCP: `start`/`stop`/`restart`/`apply_strategy`/`clear_strategy`/`reload_lists`, `busy()` — кто держит движок. |
| `nfqws_session.py` | Общий мьютекс на nfqws2/firewall + снимок состояния и возврат «как было». Берут все, кто движок МЕНЯЕТ (сканер на весь прогон, `nfqws_control`, сравнение проб); читающие — нет. Межпроцессная часть — lock-файл рядом с `settings.json`. |
| `zapret_installer.py` | Установка/обновление бинаря nfqws2 (bol-van/zapret2). |
| `strategy_builder.py` | Менеджер стратегий (единый источник: builtin JSON + пользовательские). Плюс декларативная сборка профиля: `compose_profile_args()` / `compose_profiles()` — описание (фильтр → payload/range → инстансы, порядок по §15 скила) в строку аргументов и в формат, который принимают `save_user_strategy` и `build_nfqws_args`. |
| `strategy_lint.py` | Линтер профилей nfqws2: чистые функции без I/O (окружение — аргументами). Ловит то, чего `nfqws2 --intercept=0` не ловит в принципе: неизвестную lua-функцию, незаявленный blob, декларацию после `--new`, порядок `--lua-init`, приём без фильтра, опцию, которой владеет GUI (`engine_owned_option`), UDP/QUIC-фейк с пониженным TTL (`ttl_fake_on_udp`: ICMP time-exceeded рвёт QUIC у Safari), фейк с одной маскировкой `tcp_ts` (`tcp_ts_only_fooling`: Windows меток TCP не шлёт). Тот же код — в редакторе (`web/js/utils/nfqws2_lint.js`). `error` — «так точно не сработает», `warning` — «подозрительно, но бывает осознанно». |
| `strategy_generator.py` | Генерация стратегий «на лету» (параметрические сетки приёмов desync). |
| `strategy_refine.py` | «Уточнение»: `mutations(args, protocol, lighter)` — чистая функция, варианты шагов `--lua-desync` (повторы, fooling, `tls_mod` с подставным SNI, `tls_client_hello_clone`; полегче — без шага, меньше повторов, без `tls_mod`). База — `StrategyScanner.refine_base()` (дальше всех продвинувшаяся неудачная / лучшая рабочая), варианты уходят в сканер режимом `custom`; API `POST /api/scan/refine`. |
| `freeze_probe.py` | Проба «обрыв на 16 КБ» по сетям хостингов: чистые `networks(targets)` (цели `data/tcp_targets.json` по ASN, только HTTPS), `variants(known_functions)` (приёмы `TEMPLATES` × имена `NAMES`), `candidates(state)` (находки → кандидаты подбора, их ставит первыми `StrategyScanner._freeze_first`, сохраняются в resume), `network_profile`/`with_profile` (профиль `--ipset=lists/asn<N>.txt` ПЕРВЫМ поверх текущей стратегии, id `net16k-…`). Прогон: замер мимо очереди (`probe_mark`), подбор в песочнице под владельцем `OWNER_FREEZE`, итог `<config_dir>/freeze.json`; `apply_network(asn)` — `load_by_asn` + `save_ipset` + `safe_apply.start`. API `/api/scan/freeze*`. |
| `profile_import.py` | Импорт чужого профиля: конфиг zapret2 / nfqws2-keenetic / строка nfqws2 → профили стратегии. `convert(text, env)` — чистая функция (пути и «есть ли файл» — в `env`): перенос `@lua/`/`@bin/`/`lists/`, выброс опций движка (`strategy_lint.ENGINE_OWNED_OPTIONS`) и `<HOSTLIST>`, списки-only переменные — к каждому профилю, глобальные `--blob`/`--lua-init` — к следующему профилю, v1 — предупреждение. `import_text` — с путями устройства; API `POST /api/strategies/import` (ничего не сохраняет), UI — «Вставить из буфера» в «Стратегиях». В ответе `missing_files` — файлы, на которые ссылаются аргументы и которых нет на устройстве (`{kind: lua|blob|hostlist|ipset, name}`). |
| `bundle_import.py` | Импорт бандла Zapret2_AutoTuner (`zapret-autotuner-bundle` v1): стратегия + hostlist'ы, ipset'ы, блобы, lua одним JSON. `validate_bundle` (имена по правилам менеджеров, блоб ≤ 64 КБ, без `--new`/`--dpi-desync`), `plan_bundle` (что создаётся, какие имена заняты), `rename_map`+`rewrite_args` (режим «переименовать» переписывает и ссылки в args), `apply_bundle` — сохраняет через менеджеры, стратегию не применяет. API `POST /api/strategies/import-bundle` (`dry_run` по умолчанию, 409 при конфликте), UI — «Импорт бандла» в «Стратегиях». Не пишет то, что здесь уже есть таким же (`same`), скрипты из `import/lua` не пишет никогда (отличающиеся — `kept` с предупреждением), а блобы с именами реестра каталога и `init_vars` не заменяет: отличающиеся — конфликт `rename_only`, только «переименовать». `rewrite_args` переписывает ссылки по токенам тем же разбором, что у запуска. Имена `init_vars` при подключённом `init_vars.lua` — тоже только под новым именем (`_init_vars_refs`). |
| `bundle_export.py` | Обратная сторона: стратегия → бандл AutoTuner со всем, на что ссылаются профили (`references`: списки из `lists/`, блобы и паттерны с учётом аргументов функций, lua из `lua/` и автоподключаемые скрипты GUI). `build_bundle` — чистая функция на функциях доступа к файлам, `export_strategy` — с менеджерами роутера; «голый» приём — с фильтром запуска (`_as_launched`), пути к спискам и lua — переносимые (`lists/`, `@lua/`). API `GET /api/strategies/<id>/export-bundle`, UI — «⋯ → Скачать бандл». Эталон — `tests/data/autotuner/zapret-gui-bundle.json` (копия у AutoTuner). |
| `strategy_scanner.py` | Автоперебор стратегий против целей, ранжирование от простых к сложным. Формула ранжирования (`compose_score`) и правило «baseline открыт — кредита нет» (`credit_success`) вынесены на уровень модуля: их же зовёт движок экспериментов. `start(custom=…)` — «своя стратегия» вместо каталога (режим `custom`): текст разбирает `core/custom_candidates.py` (только шаги `--lua-desync`, до 10 кандидатов, отбраковка до запуска линтером с окружением из `core/lint_env.py`). |
| `strategy_experiment.py` | Эксперименты A/B со стратегиями: варианты (`args`/`strategy_id`/`profiles`), baseline без обхода, пробы с медианой по повторам, дельта к baseline, хвост лога движка по окну варианта, правила-подсказки «почему не сработало» (`HINT_RULES` — данные), по желанию — tcpdump по окну варианта (`capture`) и lua-дамп того, что получил движок (`lua_capture`, `core/lua_capture.py`). Состояние возвращается в `finally`, `keep_best` живёт только до `ttl_sec` (дедмен-свитч), снимок дублируется на диск — `recover_after_restart()` при старте GUI. |
| `strategy_state.py` | Persist выученных стратегий (state.tsv от z2k-state-persist.lua: закреплённая `nstrategy` на домен). |
| `healthcheck.py` | Healthcheck-демон (autocircular watchdog): фоном дёргает референс-домены служб и чинит упавшее. |
| `scan_targets.py` | Профили целей подбора. |
| `catalog_loader.py` / `catalog_merge.py` | Загрузка INI-каталогов стратегий и merge по `section_id` с сохранением локальных секций (используется `asset_importer` при импорте bundled-каталогов). |
| `hostlist_manager.py` | Hostlist'ы доменов nfqws2 (суффикс-матчинг поддоменов). `netrogat` (исключения) — итог `base + user`: правки через UI пересчитывают `netrogat.user.txt`, обновление GUI уносит ручные добавления в него и пересобирает итог (rescue/rebuild в `asset_importer`). |
| `ipset_manager.py` | IP-списки (ipset/nftset, загрузка по ASN). |
| `blob_manager.py` / `blob_registry.py` | Блобы для fake-пакетов (hex, генерация fake ClientHello). |
| `lua_manager.py` | Lua-скрипты nfqws2. |
| `hosts_manager.py` | `/etc/hosts`. |
| `firewall.py` / `firewall_persistence.py` | Правила перенаправления трафика в nfqws2 + их персистентность. `uncovered_filter_ports` — порты профилей стратегии вне перехвата (предупреждение при старте). Приёмы d2k: connmark-исключение для меток проб GUI (`nfqws.desync_mark_probe`) и клиентов `ip rule` мимо WAN (только без привязки к WAN), разгрузка PPE Keenetic в цепочках `nfqws_ppe_pre/_fwd` (`ppe_available` по `/proc/net/ip_tables_targets`). **Каждое новое правило — в обоих путях**: Python (`_apply_ipt_family`/`_apply_nftables`) и shell (`FIREWALL_SH_FUNCTIONS` для автозапуска и reapply-хука; переменные — в `render_run_conf` и шаблоне S99zapret). |
| `route_marks.py` | Какие fwmark выбирают `ip rule` с другим выходом (VPN, туннель, blackhole): разбор `ip rule`/`ip route` — чистые функции, shell-двойник `_routed_marks`. |
| `probe_mark.py` | SO_MARK собственных проб с проверкой чтением; `baseline_mode()` решает, можно ли мерить «без обхода», не гася движок (метка ставится и правила с исключением есть). `marking(mark, ports=(lo, hi))` ещё и занимает исходный порт из диапазона — дорожка параллельного подбора. |
| `scan_parallel.py` | Параллельный подбор, чистые функции: `slots_for_memory(meminfo)` (дорожек по памяти), `slot_mark/slot_ports/slot_filter(k)` (метка в битах `PAR_MASK`, 64 исходных порта, `--filter-mark`), `combine(args_lists)` (одна командная строка nfqws2 на пачку: глобальные `--blob`/`--lua-init` наверх, фильтр дорожки в каждый профиль, конфликт blob'ов — по одной). Сканер: `_decide_parallel` (песочница, nfqws2 1.0.5+, `scan.parallel` или поле `parallel` старта), `_probe_batch`/`_run_batch` (находка пачки перепроверяется по одной); правила — `apply_sandbox_rules(slots=…)` ставят метку дорожки по порту. |
| `community_strategies.py` | База стратегий сообщества по AS (чтение базы nfqws2-ui): чистые `parse_items(data, asn)` (данные из интернета — только шаги по `STEP_RE`, иначе запись целиком мимо), `candidates(items, host, host_asn, proto)` (свежие → этот сайт → его сеть → «подтвердили − не сработала», `skipped` не пробуются, до `MAX`), `share_url(repo, outcome, fields)` (предзаполненная issue `template=strategy.yml`). Сеть: `load(asn)` (`data/AS<N>.json`, кеш во временном каталоге: сутки / 10 минут на ошибку, 404 — «пусто»), `provider(detect)` (`community.asn` или RIPEstat whats-my-ip → network-info), `scan_candidates` (с линтером устройства) — его зовёт `StrategyScanner._community_first` при `scan.community` / поле `community` старта. API `/api/scan/community*`; кандидат несёт `label=community`, `source_file=community:<id>` — по ним UI рисует «Подтвердить»/«Не сработала». |
| `release_verify.py` | Проверка выпуска перед самообновлением: архив сверяется с `SHA256SUMS` (целостность; подписи выпусков пока нет). |
| `device_schedule.py` | Расписание обхода по устройствам (`firewall.device_schedule`, issue #381): в окна правил устройства (IP/подсеть/MAC → адреса по `ip neigh`) метятся connmark-исключением (`nfqws.desync_mark_postnat`) — основной набор пропускает их мимо очереди. Чистые функции (разбор, окна через полночь, `nft_script`) + поток-планировщик `get_device_scheduler()`. **Исключение из правила «каждое правило — в обоих путях»**: свои правила (`mangle zgui_sched` с прыжком из PREROUTING / таблица `inet zgui_sched`, priority -160) планировщик держит сам и раз в тик проверяет, что они на месте, — shell-путь и `firewall.py` их не знают. API — `api/device_schedule.py`, UI — `web/js/components/device_schedule.js` на странице «Управление», MCP — поле `device_schedule` в `firewall_status`. |
| `device_quota.py` | Дневные квоты времени (`firewall.device_quota`): минута засчитывается, если адреса правила отправили за неё ≥ `active_packets` пакетов (счётчики — правила без действия в цепочке `filter zgui_quota`, в которую прыгают FORWARD и INPUT — transparent-режим заворачивает клиентов в INPUT; в nft — цепочки forward/input таблицы `inet zgui_quota`, priority -5; читаются `iptables -nvxL zgui_quota` / `nft list table`); исчерпано — `REJECT` от устройства и `DROP` к нему до полуночи (`tz_offset`), DHCP и DNS роутера остаются. Минуту засчитывает только тик потока (`tick(count=True)`), внеочередные тики (сохранение, `grant`) лишь применяют блоки. Чистые `normalize_*`, `count_minute`, `left_minutes`, `parse_ipt_list`, `parse_nft`, `nft_script`; поток `get_device_quota()` (первый тик сразу, дальше раз в 60 с), счёт дня в `<config_dir>/device-quota.json` (раз в 5 мин, при блоке и при остановке), `grant()` — минут на сегодня. Правило опознаётся набором устройств (`rule_key`). Как и `device_schedule`, свои правила держит сам; teardown снимает. API `/api/device-quota*`, UI `components/device_quota.js`, MCP `device_quota_status`/`device_quota_grant`, поле `device_quota` в `firewall_status`. |
| `lan_probe.py` | Проба «как клиент LAN»: временный netns `zgui_probe` + veth `zgp0`/`zgp1` в мосту LAN (`br-lan`/`br0`), адрес — свободный с конца подсети (`pick_address`), шлюз и DNS — роутер (`/etc/netns/…/resolv.conf`); внутри — этот же файл как скрипт (`python3 -I … --child`, только stdlib: DNS → TCP → TLS с SNI); `compare()` с пробой роутера → `both`/`lan_fails`/`router_fails`/`both_fail`; netns убирается всегда. На Keenetic недоступно (`availability`). API `/api/diagnostics/lan-probe`, MCP `lan_probe`. |
| `keenetic_policy.py` | Политика доступа Keenetic для перехвата (`firewall.keenetic_policy[_exclude]`, паритет с POLICY_NAME nfqws2-keenetic): метка из `ndmc -c show ip policy`; в shell — `_policy_resolve` в `FIREWALL_SH_FUNCTIONS`. |
| `asset_importer.py` | Импорт bundled-ассетов (blobs/lua/lists) в рабочие директории. Управляемые файлы перезаписывает, НО: `*.user.txt` не трогает никогда, а `netrogat.txt` не копирует — пересобирает из `netrogat.base.txt + netrogat.user.txt` (rescue перед синком уносит ручные правки в user-слой). |

### 5.3 Тестеры и диагностика — `core/testers/` + `core/`

| Модуль | Назначение |
|--------|-----------|
| `blockcheck.py` | Оркестратор Python-проб: запускает все тестеры, агрегирует вердикт. |
| `blockcheck2.py` | Запуск ОРИГИНАЛЬНОГО `blockcheck2.sh`/`blockcheck.sh` из zapret2 как подпроцесса с потоковой телеметрией в GUI. |
| `blockcheck2_patch.py` | Клон установленного `blockcheck2.sh` с правками GUI по якорям (`GUI_STOP_AFTER`, печать каждой рабочей стратегии, `iptables -w`); якорь не найден — `PatchError`, клон не собирается. Чистые функции. |
| `blockcheck2_multi.py` | Вкладка «Несколько доменов»: копии клона параллельно (до 4), домены с общими IP — одной копией (`group_by_ips`), `LineParser` (ok/total по блокам), снятие обхода через `nfqws_session` (владелец `blockcheck`). |
| `strategy_combine.py` | Общая стратегия из находок: профили по семействам HTTP/TLS/QUIC с `--hostlist-domains`, через `--new`; режимы grouped (жадное покрытие), per_domain, custom, all (декартово произведение с лимитом); `--blob=`/`--lua-init=` выносятся до первого `--new`. |
| `models.py` | Модели данных blockcheck (Status/Type enum'ы и пр.). |
| `targets.py` | **Общий** каталог целей: сервисы для карточек «Диагностики» + домены по умолчанию для теста доступности. Добавлять сервис — только здесь. |
| `block_detector.py` | Фоновой мониторинг: домены из живого DNS (dnsmasq/AdGuard/AF_PACKET), периодическая проба, автодобавление в списки. |
| `testers/probe.py` | **Общая** быстрая проба DNS→TCP→TLS→HTTP + единый словарь кодов (`PROBE_CODES`) и их привязка к `DPIClassification`. Ею пользуются `block_detector.py` и DNS-фаза `blockcheck.py`. |
| `testers/tls_tester.py` | HTTPS/TLS-проба через сырой socket (ClientHello-варианты). |
| `testers/tcp_test.py` | Детект DPI, рвущего TCP на 16–20 КБ: приём (`check_tcp_16_20`) и отправка — TX-лестница `check_tcp_tx_volume` (HEAD keep-alive с мусорным заголовком, `raw_data.direction="tx"`). |
| `testers/dpi_differential.py` | Дифференциальные вопросы к DPI (d2k): целиком → разрез после 1-го байта → чужое имя на тот же IP; разбор ответа по записям TLS и дерево `decide` — чистые функции. Вызывают blockcheck (`_run_differential`) и MCP `dpi_classify`. |
| `testers/body_tester.py` | Глубокая загрузка тела HTTP(S), детект `FAKE_LEAK`. |
| `testers/quic_tester.py` | QUIC/HTTP-3 (UDP/443) проба. |
| `testers/stun_tester.py` | STUN/UDP-связность. |
| `testers/dpi_classifier.py` | Таксономия ошибок DPI + агрегирование. |
| `testers/isp_detector.py` | Блок-страницы провайдера, HTTP-инъекции, off-domain redirect. |
| `testers/youtube_cdn.py` | Реальные CDN-шарды googlevideo + детект троттлинга. |
| `testers/proxy.py` | Минимальный SOCKS5/HTTP-CONNECT клиент (пробы через прокси). |
| `diagnostics.py` | ping/HTTP/DNS, firewall-статус, **конфликты процессов и окружения** (`check_nfqws_conflicts`, `check_known_conflicts`/`evaluate_conflicts`). |
| `devices_discovery.py` | Устройства LAN (dhcp.leases/ARP). |

### 5.4 Туннели: sing-box, mihomo, AmneziaWG

Каждый движок следует одному паттерну: `*_platform` (пути/init) →
`*_detector` (детект окружения) → `*_installer` (бинарь) → `*_manager`
(CRUD конфигов + up/down) → `*_autostart` (init-скрипт).

Обвязка у трёх движков **одна** — `core/engine_common.py`: лимит памяти Go
(`<engine>.go_mem_enabled/go_gogc/go_memlimit_mb` → `GOGC`/`GOMEMLIMIT` в
`launch_env`), режим отладки (`<engine>.debug_log`), init-скрипт
автозапуска через `app.py --apply-/--stop-<engine>-autostart`
(`render_autostart_script`, флейворы systemd/OpenWrt/Entware, `enable`
после установки), `autostart_status/apply/stop`, снимок для разбора
(`proxy_diagnostics`, `process_info`: RSS, потоки, аптайм) и
лог-гард (`start_log_guard`: обрезка логов движков больше 2 МиБ).
`singbox_autostart`/`mihomo_autostart` — тонкие обёртки над ним, AWG
пользуется теми же функциями из `awg_manager`. Новая возможность одного
движка добавляется сюда и сразу всем трём — UI (`components/engine_tools.js`),
REST (`api/engine_wrapper.py`) и MCP (`tunnel_log`, `tunnel_diagnostics`,
`tunnel_settings`) уже общие.

| Группа | Модули |
|--------|--------|
| **sing-box** | `singbox_platform`, `singbox_detector`, `singbox_installer`, `singbox_manager`, `singbox_autostart`, `singbox_config` (парсер/валидатор/билдеры outbound'ов + `make_urltest_outbound`/`make_selector_outbound`/`wrap_in_group`), `singbox_transparent` (iptables TProxy/Redirect/Hybrid + `scope='self'` для ПК с 1 NIC), `singbox_transparent_nft` (nftables), `singbox_fakeip` (TUN+FakeIP «умный доменный роутинг»), `singbox_watchdog` (авто-рестарт зависшего инстанса по Clash API). |
| **mihomo** | `mihomo_platform`, `mihomo_detector`, `mihomo_installer`, `mihomo_manager`, `mihomo_autostart`, `clash_yaml` (clash-YAML → sing-box outbound + эмиттер/URI-конвертеры), `mihomo_proxies` (прокси-таблица + Clash API), `mihomo_proxy_tester` (TCP-отсев + e2e через движок). |
| **AmneziaWG** | `awg_platform`, `awg_detector`, `awg_installer`, `awg_keenetic_setup`, `awg_manager`, `awg_config` (парсер `.conf`), `awg_init_script`, `awg_autostart_manager`, `awg_watchdog` (авто-реконнект), `warp_generator`/`warp_importer`/`awg_warp_in_warp` (Cloudflare WARP). |
| **Генератор конфигов** | `vpngen/` — WARP (WireGuard и MASQUE) и Proton VPN для AWG/usque/sing-box/mihomo: `keys` (X25519/Ed25519/P-256 на чистом Python), `net` (транспорт «напрямую/обход/авто»), `presets`, `warp`, `proton`, `render`, `generate` (оркестратор, сохранение без перезаписи). Скил `vpngen`. |
| **Мастер настройки** | `setup_wizard` — «одна кнопка» для новичка: конфиг (генератор/ссылка/текст/существующий; для sing-box/mihomo — новый с TUN) → старт → автозапуск → маршрут единого слоя. UI — `web/js/pages/setup_wizard.js` на общем `components/wizard.js`; тот же компонент — мастера для новичков в «Маршрутизации» (`routing_unified.js`, «Маршрут по шагам») и «Оптимизациях» (`tunnel_optimizer.js`). Проверка синтаксиса конфига любого движка — `vpngen.generate.check_output` + `POST /api/vpngen/check`, в UI — `components/config_check.js` (`ConfigCheck.show`). |

### 5.5 Подписки и пул серверов

| Модуль | Назначение |
|--------|-----------|
| `subscription_importer.py` | Извлечение URI из текста/base64, классификация схем. |
| `singbox_subscription.py` | URI (`vmess/vless/trojan/ss/hysteria2/tuic`) → sing-box outbound. |
| `subscription_manager.py` | Сохранённые подписки: URL в settings, фоновое автообновление, обёртка в urltest/selector, `fetch_outbounds()`; `request_headers(sub)` — UA-пресет или свой и HWID устройства (`device_hwid`), `happ://crypt4/` в URL и ответе (`_plain_url`, `expand_crypt4`), защита от усадки `shrunk()` (обход — `refresh_one(sid, force=True)`). |
| `server_pool.py` | Пул из публичных источников: реестр источников + пресеты, дедуп, **last-good кэш** (не затирать при пустом), cap, сборка одного конфига `server-pool`, фоновый `PoolRefresher`. |
| `proxy_tester.py` | Гибридный тестер: TCP-отсев + e2e-замер задержки через одноразовый sing-box + Clash API `/proxies/<tag>/delay`. |
| `proxy_traffic.py` | Учёт трафика per-outbound: фоном опрашивает Clash API `/connections` запущенного инстанса (sing-box и mihomo) → колонка «Трафик» в прокси-таблице. |

### 5.6 Списки и единый слой

| Модуль | Назначение |
|--------|-----------|
| `named_lists.py` | Именованные списки доменов/CIDR: `classify_entry`/`parse_entries`, CRUD, `update_fields`. Общее хранилище для единого слоя и nfqws2. |
| `list_updater.py` | Курируемые списки доменов (podkop-стиль): пресеты itdoginfo, `merge_preserving_manual` (сохраняет ручные правки), фоновый `ListRefresher`. `extra_urls` пресета/списка — доп. источники (подсети сервиса), `source_urls()`; ошибка любого источника откладывает обновление целиком. |
| `list_subscriptions.py` | Подписки хостлистов и ipset-файлов nfqws2 на URL (`lists.subscriptions`): тот же merge с сохранением ручных правок (снимок источника — `.<имя>.remote` рядом с файлом), пустой ответ не затирает, тикает в `ListRefresher`. API — `api/list_subscriptions.py`, UI — `web/js/components/list_subscription.js`. |

**`core/unified/`** — единый слой «назначение → метод»:

| Модуль | Назначение |
|--------|-----------|
| `model.py` | `Destination` (domains/cidrs/list_ids/geosite/geoip + `resolve()`), `parse_method`, `UnifiedRoute` (+ селекторы `devices[]`/`dscp`). |
| `storage.py` | Хранилище маршрутов в `settings.json`. |
| `manager.py` | CRUD + применение (тонкая оркестрация для API). |
| `applier.py` | Применение метода: tunnel → routing-rule, nfqws2 → hostlist, direct → снятие; раскладка `devices[]`/`dscp` в производные `DeviceRoutingRule`/`DscpRoutingRule`. |
| `migration.py` | Миграция legacy `routing.rules` (не `uni-*`) в маршруты единого слоя (`mig-<id>`, идемпотентно); `migrate_on_boot()`. |
| `monitor.py` | TLS-проба назначения, история успешности в RAM, фоновый цикл. |
| `failover.py` | Чистая `decide()` (порог/гистерезис/cooldown) + `step()` переключения. |
| `geo_engine.py` | geosite/geoip для `singbox:` — инжекция route-правила через sidecar. |
| `nfqws_hostlist.py` | Агрегат доменов nfqws2-маршрутов → `--hostlist`. |
| `scanner_hint.py` | Связка с strategy-scanner (подбор для деградировавшего nfqws2). |
| `bulk.py` | Много маршрутов сразу: `validate_destination` (домены/шаблоны/CIDR при сохранении из формы, API, MCP, импорта — `save_route(validate=True)`), `find_overlaps` (один трафик в нескольких маршрутах), `bulk` (вкл/выкл/удалить/сменить метод), `export_routes`/`import_routes`. |

**`core/routing/`** — низкоуровневый selective routing (под капотом
единого слоя и AWG-routing):

| Модуль | Назначение |
|--------|-----------|
| `manager.py` | `RoutingManager` — оркестратор. |
| `rules.py` / `storage.py` | Типы правил + хранилище. |
| `domain_rule.py` / `device_rule.py` / `dscp_rule.py` | Применение/снятие по типу. |
| `ipset_backend.py` / `nftset_backend.py` / `ndms_backend.py` | Бэкенды (Entware ipset / OpenWrt nftables / Keenetic-native). `choose_backend()` выбирает. Mark-правила: iptables — цепочки `AWG_ROUTING_PRE/OUT` целиком одним `iptables-restore --noflush` (`sync_mark_entries`), nft — транзакция `nft -f` по комментарию `awgr:<set>`; на запись три правила (connmark → mark, set → mark, set → connmark), ответный трафик не метится. |
| `marks.py` | Метки маршрутов: поле бит `0x0FFF0000`, слоты по ключу без коллизий (`routing.mark_slots`), `--set-xmark`/`ip rule fwmark value/mask` (BusyBox `ip` — без маски), распознавание старых меток. |
| `set_ttl.py` | Срок записи в наборе = TTL из DNS + запас (`routing.set_ttl`): набор не копит чужие IP CDN, живые соединения держатся на connmark. |
| `domain_match.py` | Записи доменов: домен (с поддоменами), wildcard, `regexp:`; `Matcher`, `plain_domains` (только домены — dnsmasq/NDMS/резолв), `validate_entry`. |
| `guardian.py` | Сторож: хук netfilter.d/hotplug (`101-zapret-gui-routing.sh`) → SIGUSR2 → `restore_firewall()` после перезаписи netfilter прошивкой (сначала проверяет, что пропало — `marks_in_place`/`is_hooked`/`added`; Keenetic зовёт хук и без перезаписи, поэтому «ничего не пропало» — только DEBUG, а одинаковое «вернули» — раз в час со счётчиком, `_log_restore`); netlink (link/addr) → `apply_all_on_interface_up` для любого движка. Стартует из `main()`, не из `create_app`. |
| `dnsmasq_integration.py` / `doh_resolver.py` | Domain-routing через dnsmasq + DoH-резолв для pre-population set'ов. |
| `alias_resolver.py` | `geosite:`/`geoip:` → списки доменов/подсетей. |
| `masquerade.py` | MASQUERADE/SNAT на исходящий tunnel-интерфейс. |
| `dns_intercept.py` | Перехват DNS-запросов на роутере (заворот на свой резолвер): UDP и TCP, ответ с адреса запроса (IP_PKTINFO), имена цепочки CNAME, TTL записей, вырезание AAAA доменов маршрутов (`drop_aaaa`), шаблоны wildcard/regex. |
| `domain_refresh.py` | Фоновый пере-резолв доменных правил: IP за доменом меняются, set'ы протухают. |
| `sweeper.py` / `doctor.py` | Уборка осиротевших правил/set'ов + диагностика «почему маршрут не работает». |

**`core/ndms/`** — Keenetic RCI: `rci_client` (HTTP к Router Control
Interface), `commands` (интерфейсы, политики хостов), `wg_discovery`,
`ping_check`.

**`core/connectivity/`** — `matrix` (связность туннелей), `traffic`
(RX/TX-серии в RAM для sparkline).

### 5.7 Прочие движки и фоновые службы

| Модуль | Назначение |
|--------|-----------|
| `usque_manager.py` / `usque_watchdog.py` | WARP/MASQUE через usque: регистрация сессии, TUN-интерфейсы, старт/стоп + авто-реконнект. |
| `warp_in_warp.py` / `warp_in_warp_watchdog.py` | Двойной туннель (`masque_masque` / `masque_awg` / `awg_masque`) и его сторож. |
| `tgproxy_manager.py` / `tgproxy_redirect.py` | Telegram Tunnel: оба движка (`tg-ws-proxy-go`, резервный `tg-mtproxy-client`), секрет и `tg://proxy`, заворот CIDR датацентров. |
| `opera_proxy_manager.py` / `opera_proxy_watchdog.py` / `opera_proxy_chain.py` | Opera VPN (SurfEasy): локальный HTTP/SOCKS5-прокси, сторож с TCP-пробой, цепочка через другой транспорт. |
| `mihomo_config.py` / `mihomo_routing.py` / `mihomo_watchdog.py` | Генерация clash-YAML, доменный роутинг mihomo, авто-рестарт зависшего инстанса. |
| `dns_routing.py` | Правила «домен → свой DNS». Каталог публичных резолверов (DoH/DoT) — в `routing/doh_resolver.py`. Псевдосервер `auto` → `auto_server()` (лучший по замеру, до замера — Cloudflare). |
| `dns_bench.py` | Замер DNS-пресетов: свой разбор DNS-пакетов (`build_query`/`parse_response`), `udp_query`/`doh_query`/`dot_query`, подмена (`_spoofed`: UDP против DoH по `SPOOF_PROBE`), чистый `pick_best`; `autoselect()` пишет `dns_routing.auto_server` и пересобирает правила с `auto`; фоновый `tick()` раз в 10 мин (перезамер раз в `auto_bench_hours`, пока есть правила `auto` и жив WAN). API `/api/dns-routing/bench`, `/autoselect`; MCP `dns_benchmark`, `dns_autoselect`. |
| `leak_check.py` | Утечки IP и DNS: внешний IP напрямую и через транспорты `download_transport`, резолверы роутера через bash.ws (`dns_leak`); чистые `parse_ip`, `parse_dns_report`, `evaluate` (`level` ok/warn/bad/incomplete — неполная проверка никогда не «ok»). API `/api/diagnostics/leak-check`, MCP `leak_check`. |
| `tunnel_monitor.py` / `tunnel_optimizer.py` | Метрики туннелей (rx/tx, latency) / MTU·PMTU, TCP-буферы, BBR по профилям. |
| `foreign_services.py` | Сторонние экземпляры движков: чужие init-скрипты (`S51usque`, `S99sing-box`…), чужие процессы (не в pid-файлах наших менеджеров и не потомки GUI), конфликты имён интерфейсов. Отключение скрипта (Entware — снять бит исполнения, procd — `disable`), «передать GUI» (`adopt`: конфиг → профиль GUI → погасить чужое → поднять через `tunnels_control` → автозапуск GUI, откат при неудаче), режим `exclusive`, сторож `ForeignGuard`. Состояние — `foreign-services.json` рядом с `settings.json`. Всё, что меняет систему, — только по действию пользователя. API `api/foreign_services.py`, страница `web/js/pages/foreign_services.js`. |
| `tunnels_overview.py` | Сводка по всем шести движкам в одной форме записи (установлен/запущен/инстансы/трафик с указанием источника). Используется MCP (`tunnels_status`), доступна UI и CLI. |
| `auto_remediation.py` | Авто-починка: по сигналам мониторинга поднимает упавшее и переключает метод. |
| `iface_socks.py` | SOCKS-прокси, привязанный к интерфейсу (`SO_BINDTODEVICE`) — регистрация usque/WARP через уже работающий обход. |

### 5.7a geneva_c и режим «Авто»

Справочник — скил [`geneva`](.claude/skills/geneva/SKILL.md) (§1–9 —
движок, §10 — «Авто»).

| Модуль | Назначение |
|--------|-----------|
| `geneva_manager.py` | Процессы geneva: одиночный `geneva run` (очередь 310), задачи подбора `evolve`/`eval` (311) — ручные и «Авто» (`start_auto_job`, своё состояние `state/geneva/auto/`), группы «Авто» (`auto_apply`/`auto_groups`/`auto_stats`/`auto_stop_all`, очереди 340–347). Аргументы — только чистые `build_*_args`. |
| `geneva_ext.py` | x-стратегии geneva_c 2.0 (`needs_ext`) и фейки zapret2 как блобы `z2_<имя файла>` (`blob_files`, `argv`: `--ext` и `--ext-blob` сразу после команды). Договор с Zapret2_AutoTuner: то же правило имён, общий тест `tests/data/geneva/z2-blob-names.json`. |
| `bypass_engine.py` | Какой движок обходит (nfqws2 / geneva), переключение со снимками, пауза на подбор; учитывает «Авто» (`overview`, `switch`, `hold_geneva_for`, `boot_apply`). |
| `geneva_auto.py` | «Авто», чистое ядро: модель, пороги, книга `Book` (машина состояний), проверка огарков имени (`is_stub_host`), план групп и план профилей (`plan_profiles`, geneva_c 2.0: стратегий больше восьми), шаблоны стратегий. Без I/O. |
| `geneva_auto_observer.py` | «Авто», наблюдение: срез conntrack, оценка соединений, ключи сервисов, протокол из захвата. Чистые функции + класс `Observer`. |
| `geneva_auto_probes.py` / `geneva_auto_probe_cli.py` | «Авто», пробы без обхода и с обходом, fitness; `measure()` — проба подбора для `--probe external` (geneva_c 1.2, ответы — `geneva_manager.ExternalAnswerer`), CLI-скрипт — для `--probe exec` на старых geneva. |
| `geneva_auto_search.py` | «Авто», подбор одного сервиса: параллельный `eval`, `evolve` с продолжением, проверка на трафике. |
| `geneva_auto_fw.py` / `geneva_auto_apply.py` | «Авто», правила (nft/iptables, golden-тесты; `span` — диапазон очередей процесса профилей) и применение: `Applier` выбирает профили (один процесс на все стратегии) или группы по `features(binary)`. |
| `geneva_auto_manager.py` | «Авто», цикл `geneva-auto`, `auto.json`, включение/выключение, пауза; `get_geneva_auto_manager()`. |

Правило: пороги и переходы — в ядре (`geneva_auto.py`), не в менеджере;
I/O — только в observer/probes/fw/apply/manager; всё внешнее у классов
подменяется аргументами конструктора (так устроены тесты
`tests/test_geneva_auto_*.py`).

### 5.8 MCP-сервер: `core/mcp/`

Единственный подпакет `core/`, у которого есть **внешний потребитель —
языковая модель**. Отсюда правила, которых нет у остальных доменов:
инструмент публикуется сам (декоратор `@tool`, автозагрузка
`core/mcp/tools/*` через `pkgutil`), каждая мутация оставляет снимок для
отката, и **вся логика живёт в обычных модулях `core/`** — внутри
`core/mcp/tools/*` только упаковка аргументов и ответа. Дублировать в
MCP то, что уже умеет менеджер, нельзя: разойдётся с UI и CLI.

| Модуль | Назначение |
|--------|-----------|
| `mcp/server.py` | Диспетчер JSON-RPC: `initialize`, `tools/*`, `resources/*`, `prompts/*`, батчи, уведомления. `PROTOCOL_VERSION` = ревизия спеки, с которой мы говорим. |
| `mcp/registry.py` | Декоратор `@tool`, проверки объявления (имя, описание ≤ 300, scope/mutating, схема), `call()` и **единственная точка сериализации ответа**: маскировка секретов + обрезка по `mcp.limits.response_kb`. |
| `mcp/permissions.py` | 12 разрешений (`mcp.permissions`, все по умолчанию `false`), их зависимости, whitelist настроек на запись (`is_writable`). |
| `mcp/auth.py` | bind → Origin → Bearer-токен → рейт-лимит. Выключенный MCP отдаёт 404, а не 403: наружу не видно даже факта наличия точки. |
| `mcp/audit.py` | Журнал вызовов (`mcp-audit.jsonl`) и снимки «до» (`mcp-undo.json`) рядом с `settings.json` — откат переживает перезагрузку. |
| `mcp/crashes.py` / `mcp/issues.py` | Падения инструментов (`mcp-crashes.jsonl`: кадры проекта, `crash_id`) и черновики issue об ошибках GUI (`mcp-issue-drafts.json`): место в коде и команда воспроизведения от сервера, склейка повторов, маскировка доменов, ссылка `/issues/new` — отправляет человек. |
| `mcp/redact.py` | Маскировка секретов **по ключам, а не по значениям**; `redact_text()` для сырого вывода shell и файлов; переключатель «без маскировки» (`unredacted()`) под разрешением `secrets` и явным `raw: true` в вызове. |
| `mcp/schema.py` | Мини-валидатор JSON Schema (stdlib, без `jsonschema`). |
| `mcp/resources.py` / `mcp/config_docs.py` / `mcp/prompts.py` | Справочники `zapret://…` (живой `nfqws2 -?`, карта `--lua-desync`, каталоги), описания настроек, промты-сценарии. |
| `mcp/session.py` / `mcp/stdio.py` | Сессии legacy-SSE и stdio-мост (`ssh router zapret-gui mcp --stdio`). |
| `mcp/tools/*.py` | 119 инструментов по доменам; `_paging.py` и `_jobs.py` — общие формы списка и асинхронной задачи (реестр модули с `_` пропускает), `jobs.py` — `job_wait` (ожидание вместо опроса в цикле), `memory.py` — память подбора, `issues.py` — черновики issue. |

Логика, которую MCP **использует, но не содержит**: `nfqws_control.py`
(старт/стоп/применение стратегии — общий код для UI, CLI и MCP),
`nfqws_session.py` (мьютекс на движок), `probe_runner.py`,
`strategy_experiment.py`, `shell_exec.py`, `code_editor.py`,
`code_guard.py`, `tunnels_overview.py` (читает состояние шести движков),
`tunnels_control.py` (меняет его: поднять/погасить/переписать конфиг —
одной формой на все шесть), `traffic_capture.py` + `pcap_reader.py`
(короткий дамп после движка и его разбор в поля), `lua_capture.py`
(`--writable` + `zapret-pcap.lua`: что движок получил из очереди),
`strategy_memory.py` (память подбора: «домен → что сработало у этого
провайдера», файл рядом с `settings.json`; семейства доменов —
`family_of`/`family_candidates`), `catalog_export.py`
(argv → секция `catalogs/*.txt`, чистые функции без I/O).

**Подписка на ресурсы.** `resources/subscribe` +
`notifications/resources/updated` работают только там, где есть канал
«сервер → клиент»: на legacy-SSE и на stdio-мосте (поток-писатель
`stdio._Notifier` со своей сессией вне общего реестра и замком на
stdout). Период опроса задаёт сам
ресурс (`ResourceSpec.poll` — это цена рендера, а не желание),
отпечаток — `resources.digest()`, хранение подписок и рассылка —
`mcp/session.py`. Ради этого заведён ресурс `zapret://state/jobs`:
живой прогресс всех долгих операций из тех же источников, что у
`job_wait`.

Точная спецификация — скил [`mcp`](.claude/skills/mcp/SKILL.md);
пользовательская часть — README, раздел «Управление через ИИ (MCP)».

### 5.9 Встроенный агент: `core/agent_runner.py`, `core/llm_client.py`

Та же модель, что ходит по MCP, но локально и кнопкой на странице
«Агент». **Новых возможностей нет**: агент — это цикл «спросил модель →
она попросила инструмент → позвали `registry.call` → отдали результат».
Инструменты, разрешения (`mcp.permissions`), маскировка, журнал и
лимиты ответа — те же самые и в том же месте.

| Модуль | Назначение |
|--------|-----------|
| `llm_client.py` | Клиент к OpenAI-совместимому API на `urllib`: `/chat/completions` и `/models`. Ни `openai`, ни `requests` на роутер не едут. К локальным адресам ходим **мимо прокси окружения**: `HTTPS_PROXY` на роутере настроен на обход блокировок. |
| `agent_runner.py` | Цикл и его рамки: один прогон за раз, `agent.max_steps`, потолок вызовов, стоп-флаг, набор инструментов (`scenarios` — те, из которых состоят готовые сценарии `mcp/prompts.py`, ~30; `all` — весь реестр), обрезка вывода под окно локальной модели. |
| `api/agent.py` + `web/js/pages/agent.js` | Страница: настройки сервера модели, готовые задачи кнопками, транскрипт каждого шага. Ключ API наружу не уезжает — как токен MCP. |

Отдельный флаг `agent.enabled` (по умолчанию выключен) — это отдельная
дверь: выключенный MCP-транспорт агента не выключает, и наоборот.
Роуты `/api/agent/*` живут под общей авторизацией GUI: врезка «MCP со
своим токеном проходит мимо гейта» действует только на `/api/mcp`.

---

## 6. Backend: `api/` и REST

Каждый файл `api/<домен>.py` экспортирует `register(app)`, который вешает
роуты. Все они собираются в `api/__init__.py:register_routes(app)`.
Соглашения: `response.content_type = "application/json; charset=utf-8"`,
ответ — dict `{ok: bool, …}`, ошибки — `{ok: false, error: …}` + HTTP-код.
Всего **более 440 роутов** (route-декораторов). Установка из локального
файла во всех трёх установщиках использует общий помощник
`api/_install_upload.py` (multipart → temp → установщик).

| Файл | Префикс | Кратко |
|------|---------|--------|
| `status.py` | `/api/status` | общий статус (+`/network/environment`, `/install/transports`); `/api/dashboard/status` отдаёт и `brief` — «Кратко» на главной (`core/dashboard_brief.py`, чистая функция от того же ответа: уровень ok/warn/bad, строка, итог блоков, проблемы со ссылкой на раздел) |
| `control.py` | `/api/start`, `/api/stop`, `/api/restart` | nfqws2 |
| `strategies.py` | `/api/strategies` | стратегии и категории |
| `scan.py` | `/api/scan` | подбор стратегий |
| `blockcheck.py` | `/api/blockcheck` | тестирование/классификация DPI (Python-пробы) |
| `blockcheck2.py` | `/api/blockcheck2` | оригинальный blockcheck2.sh + стрим вывода |
| `blockcheck2_multi.py` | `/api/blockcheck2m` | несколько доменов: start/status/output/stop + `combine` (общая стратегия через `--new`) |
| `zapret_manager.py` | `/api/zapret` | установка/обновление nfqws2 (+`/releases`) |
| `hostlists.py` / `lists.py` | `/api/hostlists`, `/api/lists` | домены nfqws2 / именованные списки (+`/curated`) |
| `list_subscriptions.py` | `/api/{hostlists,ipsets}/<имя>/subscription`, `/api/list-subscriptions` | подписка файла nfqws2 на URL (GET/PUT/DELETE, `/refresh`) |
| `ipsets.py` / `blobs.py` / `lua_scripts.py` / `hosts.py` | … | IP-списки / блобы / Lua / hosts |
| `unified.py` | `/api/unified` | единый слой (routes/status/monitor/scan, `overlaps`, `bulk`, `export`/`import`) |
| `routing.py` | `/api/routing` | selective routing + `/interfaces` |
| `awg.py` | `/api/awg` | AmneziaWG (configs/up/down/warp/routing) |
| `singbox.py` | `/api/singbox` | sing-box: configs/outbounds/**proxies**/subscriptions/**pool**/**test**/transparent (scope forward·self)/autostart |
| `mihomo.py` | `/api/mihomo` | mihomo: configs/**proxies**/test/traffic (+reset)/debug/install (+releases·local)/autostart |
| `engine_wrapper.py` | `/api/{awg,singbox,mihomo}/…` | общая обвязка трёх движков: `go-memory`, `configs/<name>/diagnostics` (sing-box, mihomo), у AWG — `debug`, `configs/<name>/log`, `configs/<name>/test` |
| `usque.py` / `warp_in_warp.py` | `/api/usque`, `/api/warp-in-warp` | WARP/MASQUE: регистрация, туннели, установка / двойной туннель |
| `tgproxy.py` | `/api/tgproxy` | Telegram Tunnel: оба движка, секрет и `tg://proxy`-ссылка, установка/удаление |
| `opera_proxy.py` | `/api/opera-proxy` | Opera Proxy: настройки, страны, старт/стоп, установка |
| `dns_routing.py` | `/api/dns-routing` | правила «домен → свой DNS», замер серверов (`/bench`) и автовыбор (`/autoselect`, `core/dns_bench.py`) |
| `tunnel_monitor.py` / `tunnel_optimizer.py` | … | трафик по туннелям / MTU·буферы·BBR |
| `update_checker.py` | `/api/updates` | проверка обновлений всех движков разом |
| `block_detector.py` / `auto_remediation.py` / `geosite.py` | … | фоновой детектор блокировок / авто-починка / импорт geosite |
| `connectivity.py` / `devices.py` | … | матрица связности / устройства LAN |
| `diagnostics.py` | `/api/diagnostics` | ping/http/dns/conflicts/**known-conflicts**/firewall/system/**selfcheck**/**help-report** («Отчёт для помощи», `core/help_report.py`: оба варианта маски одним ответом)/**site-trace** («Куда пойдёт сайт», `core/site_trace.py`: разбор профилей и выбор профиля — чистые функции, слои — ввод-вывод; тот же ответ у MCP `site_trace`)/**leak-check** (утечки IP и DNS, `core/leak_check.py`)/**lan-probe** («как клиент LAN», `core/lan_probe.py`) |
| `flash.py` | `/api/flash` | «Память (flash)»: `status` (носители, износ, запись, «кто пишет», настройки, профили, подсказки — одним ответом), `settings` (PUT, сохранить и применить), `action`, `stats/reset` |
| `notify.py` | `/api/notify` | уведомления в Telegram: настройки (токен не отдаётся), пробное сообщение, поиск чата, отправка очереди |
| `history.py` | `/api/history`, `/api/safe-apply` | история файлов (список, diff, restore, undo, scan) / применение с проверкой (start, confirm, rollback, mark-working, restore-working) |
| `healthcheck.py` | `/api/healthcheck` | autocircular-демон: enable/disable/run/status/config |
| `backup.py` / `config_api.py` / `autostart.py` / `gui_update.py` / `logs.py` | … | бэкап / настройки / автозапуск / обновление GUI (+`/releases`) / логи (SSE) |
| `mcp.py` / `mcp_ui.py` | `/api/mcp`, `/api/mcp/ui` | MCP-сервер (JSON-RPC, legacy-SSE, loopback-only `/info`) / панель управления им. **Две разные двери:** в `/api/mcp` пускает Bearer-токен, в `/api/mcp/ui` — только авторизация GUI (панель раздаёт разрешения, и токен модели не должен их расширять — врезка в `app.py`) |
| `agent.py` | `/api/agent` | встроенный агент: настройки сервера модели, «проверить связь», запуск/остановка прогона, транскрипт. Дверь та же, что у `/api/mcp/ui` — общая авторизация GUI: врезка с Bearer-токеном действует только на `/api/mcp` |
| `v1_compat.py` | `/api/v1/*` | алиасы старых путей — чтобы внешние скрипты не сломались при переименованиях |

> Полный список конкретных роутов — в docstring каждого файла `api/*.py`
> (там перечислены методы и пути).

---

## 7. Frontend: `web/` и SPA

- **Без сборки.** `index.html` подключает скрипты тегами; деплой — просто
  копирование файлов.
- **Hash-роутинг.** `#dashboard`, `#routing`, `#singbox-configs`
  и т.д. Роутер в `web/js/` сопоставляет хэш странице. Переехавшие разделы
  перечислены в `HASH_ALIASES` (`app.js`): старый хеш редиректит на новый,
  чтобы закладки и ссылки с дашборда не ломались.
- **Страница-хаб с вкладками.** Хаб монтирует в свои вкладки
  самостоятельные страницы, вызывая их `render/destroy`; под-страницы при
  этом не рисуют собственный `page-header`. Вкладка живёт в query-части
  хеша (`#blockcheck?tab=monitor`) — хаб слушает `hashchange` сам, т.к.
  роутер при том же `pageId` перерисовку не запускает. Так сделаны два
  раздела: `blockcheck_hub.js` (тест доступности + мониторинг DNS) и
  `strategy_scan_hub.js` (официальный blockcheck2.sh + перебор по нашему
  каталогу).
- **Деление разделов.** Подбор стратегий — в «Обход DPI», диагностика — в
  «Диагностике»; «Диагностика» отвечает за устройство и окружение,
  «Диагностика блокировок» — за конкретные домены. Один и тот же
  функционал не должен появляться в двух разделах: если он нужен обоим,
  общей делается реализация (`core/testers/probe.py`, `core/targets.py`),
  а между разделами ставится переход (кнопка «Разобрать»).
- **Каждая страница** (`web/js/pages/*.js`) — IIFE-модуль с
  `render(container)` и `destroy()`. `destroy()` обязан гасить таймеры/
  SSE (см. `diagnostics.js`, `singbox_configs.js` — там есть poll-таймеры).
- **API-хелпер** `web/js/api.js`: `API.get/post/put/delete(path, body)` →
  Promise(JSON), бросает на ошибке.
- **Компоненты** `web/js/components/`: `sidebar` (меню + мобильный бургер; «Простое меню» — пункты с `simple: true`, ключ `zapret-gui-nav` в localStorage),
  `toast` (`Toast.success/error/info/warning`), `list_ui` (универсальные
  списки), `sparkline` (inline-SVG графики), `help` (модалка с примерами,
  кнопка «?»), `theme` (тема ☾/☀). Переиспользуемые блоки разделов:
  `setup_ui` (общий «Окружение» + «Установка», + под-компонент
  `InstallExtras` — версия/транспорт/локальный файл), `proxy_table`
  (общая прокси-таблица sing-box/mihomo), `transport_select` (селект
  «Качать через»), `expert` (режим «эксперт» — CSS-классы `.expert-only`/
  `.expert-note`, галка в футере).
- **Утилиты** `web/js/utils/`: `autocomplete`, `debounce`, подсветка
  синтаксиса (`syntax`, `lua_syntax`).
- **Язык интерфейса** (`web/js/utils/i18n.js`, подробно —
  [docs/i18n.md](docs/i18n.md)). Тексты пишутся по-русски прямо в
  шаблонах; в английском режиме переводчик проходит DOM по словарю
  «русская фраза → English» (`web/js/i18n/en.text.js`) и следит за
  изменениями. Новая русская строка в UI → `node tools/i18n_extract.js
  --missing` и перевод в `en.text.js`; `tests/test_i18n.js` упадёт, если
  перевода нет. Логи, конфиги и прочие данные помечай `translate="no"`.
  Русские сообщения сервера (ошибки API, логи, итоги проверок из `api/`,
  `core/`, `app.py`) переводит тот же переводчик по второму словарю
  `web/js/i18n/en.server.js`: новая строка → `python3
  tools/i18n_extract_server.py --missing` и перевод там же (сторож —
  `tests/test_i18n_server.py`). Строки журнала страницы переводят сами
  через `i18n.translateText()` до подсветки.
  Даты и числа — `toLocaleString(i18n.locale())`, не `'ru-RU'`.

**Добавить страницу:** создать `web/js/pages/foo.js` (IIFE с
`render/destroy` + объект `FooPage`), подключить в `index.html`,
зарегистрировать в роутере и в `sidebar`. Вызовы — через `API.*`; HTML
экранировать (в каждой странице есть локальные `esc/escAttr`).

---

## 8. Фоновые воркеры

Все — daemon-потоки в синглтонах, поднимаются из boot-хуков `app.py`,
имеют `reconfigure()` (запустить/остановить по факту наличия работы):

| Воркер | Модуль | Что делает |
|--------|--------|-----------|
| Подписки | `subscription_manager.SubscriptionRefresher` | тянет подписки по `interval_hours` (через выбранный транспорт), пересобирает конфиг |
| Пул серверов | `server_pool.PoolRefresher` | пересобирает `server-pool` по таймеру (транспорт `singbox.pool.transport`) |
| Курируемые списки | `list_updater.ListRefresher` | обновляет named-lists с `source_url` и подписки хостлистов/ipset-файлов nfqws2 (`list_subscriptions.tick`), транспорт `lists.transport` |
| Сторож маршрутизации | `routing.guardian` | SIGUSR2 от хука netfilter.d → вернуть наши правила netfilter; netlink → применить правила поднявшегося интерфейса |
| Мониторинг единого слоя | `unified.monitor._MonitorLoop` | TLS-пробы назначений + `failover.step()` |
| Watchdog AWG | `awg_watchdog` | проба через туннель + handshake-age → рестарт |
| Watchdog sing-box | `singbox_watchdog` | связь по Clash API → авто-рестарт зависшего инстанса |
| Лог-гард движков | `engine_common.start_log_guard` | раз в 10 минут обрезает логи AWG/sing-box/mihomo больше 2 МиБ до последних 256 КиБ |
| Учёт записи на flash | `flash_wear.FlashStats` | раз в минуту `/proc/diskstats` → корзины дней в `/tmp`, на flash — раз в `flash.stats_flush_hours`; `stop()` из `_graceful_shutdown` сохраняет |
| Healthcheck (autocircular) | `healthcheck` | дёргает референс-домены служб → авто-починка |
| Трекер трафика прокси | `proxy_traffic` | опрос Clash API `/connections` → суммы per-outbound (пока инстанс жив) |
| Тестер прокси | `proxy_tester._TestJob` | разовый фоновый прогон (start → poll status) |
| Сторож сторонних сервисов | `foreign_services.ForeignGuard` | раз в минуту `enforce()`: отключённый через GUI чужой скрипт снова исполняемый (обновился пакет) — отключить; в режиме `exclusive` — все чужие скрипты и процессы движков. Спит, пока отключать нечего |

Общий паттерн «не затирать при пустом»: если внешний источник вернул
пусто/ошибку — используется прошлый успешный результат (last-good кэш),
а текущее состояние не перезаписывается. Реализован в
`server_pool` (per-source кэш) и `list_updater` (`merge_preserving_manual`).

---

## 9. Конфигурация (`settings.json`)

Единый файл (по умолчанию `/opt/etc/zapret-gui/settings.json`), читается
через `get_config_manager()`. Ключевые секции:

```jsonc
{
  "gui":    { "port": 8080, "auth_enabled": false, "cors_origins": [],
              "allowed_hosts": [], … },  // имена кроме IP/localhost — DNS-rebinding
  "zapret": { "base_path": "/opt/zapret2", "lists_path": …, "ipset_path": … },
  "nfqws":  { "ports_tcp": "80,443,…", "ports_udp": "…", "unified_hostlist": false },
  "install":{ "mirror": "", "tmpdir": "" },
  "network": { "profile": "auto" },         // auto | router | pc (детект 1 NIC)
  "lists":  { "transport": "" },            // транспорт автообновления курир. списков
  "named_lists": [ { id, name, domains[], cidrs[], source_url, interval_hours,
                     _remote, last_status, … } ],
  "singbox": {
    "subscriptions": { "<id>": { name, url, format, interval_hours, group, transport, … } },
    "pool": { "sources": {…}, interval_hours, group, cap, health_filter, target,
              transport, last_status, … },
    "watchdog": { "enabled": false, … }
  },
  "healthcheck": { "enabled": false, … },   // autocircular-демон
  "awg": { "watchdog": { "enabled": false, … }, … },
  "unified": { "routes": [ … ] },   // маршруты единого слоя (+ devices/dscp)
  "routing": { … },                 // legacy selective-routing (мигрируется в unified)
  "mcp":    { "enabled": false, "token": "", "permissions": {…}, "limits": {…},
              "probes": {…}, "experiment": {…}, "capture": {…}, "shell": {…},
              "self_edit": {…} },
  "agent":  { "enabled": false, "base_url": "http://127.0.0.1:1234/v1",
              "model": "", "max_steps": 12, "tools": "scenarios", … }
                                    // встроенный агент; разрешения берёт у mcp
}
```

Рядом с `settings.json` лежит `.server_pool_cache.json` (last-good
outbound'ы по источникам), журнал и снимки MCP (`mcp-audit.jsonl`,
`mcp-undo.json`), снимок эксперимента (`.mcp-experiment.json`) и память
подбора (`strategy-memory.json`). Конфиги движков — отдельные файлы на диске
(каталоги выбираются `*_platform.config_dir`).

> Новое поле настроек — добавляй в `DEFAULT_CONFIG` (`config_manager.py`),
> deep-merge подтянет его в существующие установки. Сохранение — всегда
> `get_config_manager().save()` (НЕ `config_manager.save_config()` —
> такой функции нет, это историческая ловушка).

---

## 10. Платформенная абстракция

Поддерживаются: **Keenetic/Entware** (S99 init.d, iptables+ipset, RCI),
**OpenWrt 22+** (procd, nftables+nftset), **generic Linux** (systemd,
iptables/nftables).

- Пути и init-скрипты — в `*_platform.py` каждого движка.
- Бэкенд firewall/routing выбирается `routing.choose_backend()` (iptables
  приоритетнее на Keenetic, nft на OpenWrt 22+).
- Keenetic-специфика (политики хостов, нативные WG) — `core/ndms/`.
- Установка не в `/tmp` на OpenWrt — `binary_installer.workbase()`.

---

## 11. Сборка, пакеты, релиз

```bash
make ipk           # Entware/Keenetic .ipk → dist/
make openwrt-ipk   # OpenWrt .ipk
make lint          # проверка синтаксиса всех .py
make release VERSION=X.Y.Z   # бампит версию, ставит тег → CI публикует
```

- `packaging/entware/` и `packaging/openwrt/` — control-файлы и init-
  скрипты пакетов.
- **CI** (`.github/workflows/`):
  - `release.yml` — сборка и публикация основного пакета, плюс
    `SHA256SUMS` всех артефактов: по нему самообновление GUI решает,
    ставить ли `zapret-gui-linux.tar.gz` (`core/release_verify.py`);
  - `build-awg-binaries.yml` — кросс-сборка `amneziawg-go`/`-tools` (тег
    `awg-bin-vX`);
  - `build-singbox-binaries.yml` — сборка sing-box под платформы.
- Версия — единый источник `core/version.py`.

---

## 12. Тесты и линт

```bash
python3 -m unittest discover tests          # весь набор (95 файлов, >1600 тестов)
python3 -m unittest tests.test_server_pool  # точечно
python3 -m pytest -q                         # то же самое, если стоит pytest (опц.)
make lint
```

> На целевых устройствах pytest обычно нет — основной прогон через
> `unittest`. То, что dev-окружение не может проверить (зависит от
> системных утилит), гоняется на устройстве: `python3 -m core.selfcheck`.

- Харнесс API-тестов — `tests/_wsgi_client.py` (`WSGIClient` +
  `build_test_app()`): гоняет реальные роуты через WSGI без сети.
- **Отказы окружения** — `tests/test_fault_injection.py` (приём Tachyon):
  диск кончился (`ENOSPC` в `fsync` атомарной записи), битые файлы
  состояния и `settings.json`, чужой процесс на PID из pid-файла,
  протухший lock `state.tsv.lock`, падающий тик фонового потока, нет
  или зависла команда (`nft`, `ip netns`), оборванная и переполненная
  загрузка. Новый модуль с файлом состояния, фоновым потоком или
  внешней командой — добавь туда свой случай.
- Юнит-тесты конфиг-зависимых модулей мокают `get_config_manager`
  (фейк с `get/set/save/load`); пример — `tests/test_named_lists.py`,
  `tests/test_server_pool.py`.
- **Чистую логику выноси в отдельные функции** — её и тестируем без I/O
  (`evaluate_conflicts`, `merge_preserving_manual`, `failover.decide`,
  `proxy_tester.parse_delay/build_test_config`).
- Зависимости для тестов: ставить ничего не нужно — bottle встроен
  (`vendor/bottle.py`, подключается `ensure_bottle()` в
  `tests/_wsgi_client.py`), `python3 -m unittest discover tests` проходит
  в чистом окружении. Опционально: `pip install pyyaml pytest`.

---

## 13. Соглашения и «куда добавить X»

**Соглашения:**

- Бэкенд и комментарии — по-русски (как в существующем коде); сообщения
  логов — через `log.*(msg, source="…")`.
- Сетевые запросы — `urllib` с таймаутом и лимитом размера; всегда
  обрабатывай `HTTPError/URLError/OSError`.
- Менеджеры — синглтоны через `get_*()` с double-checked локом.
- Firewall/routing — только свои цепочки/таблицы, идемпотентно
  (apply повторно = без дублей, remove чистит за собой).
- Не модель `cm.load() or {}` — пустой валидный dict ложноотрицателен;
  используй `cfg = cm.load(); if not isinstance(cfg, dict): cfg = {}`.

**Шпаргалка «куда идти»:**

| Хочу… | Иду в… |
|-------|--------|
| новый протокол подписки | `singbox_subscription.py` (+`_HANDLERS`), `singbox_config.py` (билдер outbound), `subscription_importer._KNOWN_SCHEMES` |
| новый источник серверов/списков | пресеты в `server_pool.BUILTIN_PRESETS` / `list_updater.CURATED_PRESETS` |
| новый тип routing-правила | `core/routing/rules.py` + `*_rule.py` + бэкенды + `unified/model.METHOD_KINDS` если метод |
| новый сетевой тест | `core/testers/`, подключить в `blockcheck.py` |
| новый REST-эндпоинт | `api/<домен>.py` (`register`), задокументировать в docstring |
| новый MCP-инструмент | `core/mcp/tools/<домен>.py` (декоратор `@tool`, логика — в менеджере, не здесь) + строка в скиле [`mcp`](.claude/skills/mcp/SKILL.md) + имя в README + тест. Сторож `tests/test_mcp_tools_docs.py` не даст забыть документацию, `tests/test_mcp_tool_counts.py` — счётчик по разрешению |
| новую страницу UI | `web/js/pages/*.js` + `index.html` + роутер + `sidebar` |
| новый фоновый воркер | синглтон с `reconfigure()` + регистрация в boot-хуках `app.py` |
| новую настройку | `DEFAULT_CONFIG` в `config_manager.py` |
| поддержку новой платформы/бэкенда | `*_platform.py` движка + `routing.choose_backend()` |
| порог, переход или шаблон стратегии режима «Авто» geneva | `core/geneva_auto.py` (константы одним блоком, `Book`, `AUTO_CANDIDATES_*`) + `tests/test_geneva_auto_core.py` + §10 скила `geneva` |
| новый протокол по первому пакету для «Авто» | `geneva_auto_observer.detect_app` (+ `REPLAYABLE_APPS` в ядре, если ответ на повтор осмыслен) |

---

Вопросы по конкретному модулю — смотри его docstring (первые строки
файла обычно объясняют назначение и формат данных) и связанный
`tests/test_<модуль>.py`.

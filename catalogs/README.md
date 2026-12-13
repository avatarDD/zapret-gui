# Каталоги стратегий nfqws2

**Единственный источник** всех builtin-стратегий проекта zapret-gui.

Пользовательские стратегии хранятся отдельно в `config/strategies/user/*.json`.

## Архитектура

```
catalogs/                  ← ВСЕ builtin-стратегии (INI, read-only)
├── builtin/               ← Полные конфигурации (с --filter-*/--new)
│   ├── zapret_gui_defaults.txt   ← дефолты zapret-gui
│   ├── winws2_presets.txt        ← winws2-пресеты, конвертированные в INI
│   ├── nfqws2_keenetic.txt       ← дефолт nfqws2-keenetic и профили его чата
│   ├── nfqws_menu.txt            ← стратегии rndnaame/nfqws-menu
│   └── z2k_*.txt                 ← оркестраторы circular/autocircular
├── basic/                 ← Базовые стратегии для быстрого сканирования
├── advanced/              ← Продвинутые стратегии
└── direct/                ← Одиночные приёмы desync (полный набор)

config/strategies/user/    ← Пользовательские стратегии (JSON, CRUD)
```

**Поток данных:**
1. `CatalogManager` загружает все INI-каталоги → ~1800 записей
2. `StrategyManager` берёт их из `CatalogManager` как builtin и
   схлопывает по `section_id` → ~730 стратегий в интерфейсе
3. Поверх загружаются user JSON-стратегии (перезаписывают по id)
4. Scanner находит рабочую стратегию → сохраняет как user JSON

## Найденные стратегии geneva

`catalogs/geneva/known-strategies.json` — поставляемый набор РАБОЧИХ
стратегий geneva из реальных сетей (тот же формат обмена, что у кнопки
«Экспорт» на странице «Стратегии»: `core/geneva_share.py`, версия 2).
Режим «Авто» вливает его один раз за жизнь инсталляции как обычный
импорт — в `state/geneva/auto/imported.json` с маркером
`known-seeded.json` рядом — и проверяет стратегии на живом трафике
сервисов: напрямую ничего не включается, а удалённые вручную не
возвращаются — пока версия набора не поднимется. x-стратегии набора (поле `ext`) требуют geneva_c 2.0 и
фейки zapret2 — без них подбор просто пропустит такие строки до
обновления движков.

## Откуда берутся и как обновляются

Каталоги — часть сборки GUI. Их «сырьё» лежит в `import/`, и на установке
и обновлении GUI `core/asset_importer.py` подмешивает его в `catalogs/`
через `core/catalog_merge.py`: слияние идёт по `section_id`, апстримная
секция побеждает на коллизии, а секции, которых в поставке нет (ваши
правки прямо в INI), сохраняются в конце файла.

Отдельной кнопки «обновить каталоги» в GUI больше нет. Раньше они
тянулись из `youtubediscord/zapret`, но в августе 2026 этот репозиторий
снят вместе со всей организацией — обновлять стало неоткуда, и загрузчик
убран (см. CHANGELOG). Если появится новый доверенный источник, его можно
вернуть: merge-семантика, ради которой всё писалось, на месте.

## Как каталоги используются

* **Семейство трафика** приёма — по имени файла: `http80_*` → HTTP,
  `tcp_*` → TLS, `udp_*` → QUIC, `discord_voice_*`/`voice*` → голос
  (`catalog_loader.catalog_family`). Подбор берёт приёмы только своего
  семейства: HTTP-приём для TLS-цели — пустая проба. Новый файл называйте
  по этой схеме, иначе он попадёт во все подборы протокола.
* **Наборы подбора** (quick ~30, standard ~80, full — все) — по очереди из
  каждой техники приёмов (`technique_key`), без повторов по аргументам.
  `label = recommended` — лишь подсказка порядка внутри техники: ею
  помечена четверть каталога, отбирать по ней одной нельзя. В списке
  стратегий GUI метки `recommended`/`stable`/`experimental` не
  показываются; `caution` — показывается как «Осторожно», `game` — «Для
  игр».
* **Одинаковый `section_id` с разными аргументами** в разных файлах
  (голос и QUIC держат `fake_2_n2` с разными блобами) — первая запись
  сохраняет id, остальные получают `<id>__<хеш args>` и подпись
  «· QUIC»/«· голос Discord». Раньше вторая была не видна ни в подборе,
  ни в списке.

## INI-формат

### Одиночная стратегия (для scanner)

```ini
[fake_badseq_disorder]
name = Fake BadSeq + Disorder
author = Community
label = recommended
--lua-desync=fake:blob=fake_default_http:tcp_seq=-10000
--lua-desync=multidisorder:pos=host+1
```

### Полная конфигурация (с фильтрами и --new)

```ini
[tcp_default]
name = Default — базовая стратегия
label = recommended
--filter-tcp=80
--lua-desync=fake:blob=fake_default_http
--lua-desync=multisplit:pos=method+2
--new
--filter-tcp=443
--lua-desync=fake:blob=fake_default_tls
--lua-desync=multisplit:pos=1,midsld
```

## Использование

```python
from core.catalog_loader import get_catalog_manager
from core.strategy_builder import get_strategy_manager

# Каталоги (для scanner)
cm = get_catalog_manager()
quick = cm.get_quick_set(protocol="tcp", family="tls")  # ~30, разные техники

# Стратегии (единый API для UI)
sm = get_strategy_manager()
all_strats = sm.get_strategies()            # каталоги + user JSON
args = sm.build_nfqws_args(sm.get_strategy("tcp_default"))

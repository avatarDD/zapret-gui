# core/geneva_manager.py
"""
Менеджер geneva_c — второго движка обхода DPI на самом роутере.

geneva_c (avatarDD/geneva_c) — порт Geneva (Genetic Evasion) на C: один
статический бинарник ``geneva`` без зависимостей. Он умеет две вещи,
которые здесь и обёрнуты:

* ``geneva run`` — исполнять стратегию Geneva на живом трафике
  (NFQUEUE 310, свои правила nft/iptables, управляющий сокет);
* ``geneva evolve`` / ``geneva eval`` — подбирать стратегию генетическим
  алгоритмом или проверять готовые, с сохранением поиска (checkpoint) и
  базой оценок (JSONL).

Стратегии Geneva — свой язык (``[TCP:flags:PA]-fragment{...}-| \\/``), не
аргументы nfqws2: они не переводятся в ``--lua-desync`` и исполняются
только этим движком. Поэтому geneva — отдельный движок рядом с nfqws2, а
какой из двух обходит блокировки, решает ``core/bypass_engine``.

Где что лежит:

* настройки и рабочая стратегия — секция ``geneva`` в settings.json;
* постоянное состояние — ``<каталог конфига>/state/geneva/``: файл
  стратегии для ``run -f``, checkpoint поиска, база оценок и
  ``search.json`` (параметры и прогресс последнего поиска — по нему
  «Продолжить» работает и после перезагрузки роутера);
* живое — в ОЗУ (``/tmp/zapret-gui/geneva``): pid-файлы, управляющий
  сокет, события JSON Lines и лог. После перезагрузки процесса всё равно
  нет, а писать каждое событие на flash незачем.

Контракт с бинарником — ``docs/PROTOCOL.md`` geneva_c, версия ``proto`` 1.
Бинарник с другой версией протокола менеджер не запускает: гадать о
формате событий хуже, чем честно сказать «обновите geneva».

Правила firewall ставит и снимает сам geneva (SIGTERM — снять, SIGKILL —
оставить). Поэтому остановка — SIGTERM с ожиданием, а SIGKILL —
только если процесс не вышел, и после него ``geneva fw down`` с теми же
очередью и портами.
"""

import json
import os
import re
import shutil
import signal
import socket
import subprocess
import threading
import time
from collections import deque

from core import geneva_ext
from core import geneva_auto as ga
from core.log_buffer import log


# Версия протокола событий и управляющего сокета, которую мы понимаем.
PROTO = 1

# Очереди NFQUEUE: nfqws2 держит 300–303, geneva run — 310, оценщик
# (evolve/eval) — 311. Так движки не делят одну очередь.
RUN_QUEUE = 310
EVAL_QUEUE = 311
# Группы режима «Авто»: свой ``geneva run`` на каждую стратегию, очереди
# 340..340+N-1 (N — geneva.auto.max_groups). Правила ставит zapret-gui
# (core/geneva_auto_fw), у процессов ``--firewall none``. Граница — та
# же константа, что у валидатора карточки, чтобы применение не
# отказывало на сохранённых настройках.
AUTO_QUEUE_BASE = 340
AUTO_QUEUE_MAX = ga.MAX_GROUPS_LIMIT
# Подборы «Авто» рядом (geneva.auto.split_workers): слот 0 — задача
# ручного подбора (очередь 311), слоты 1–3 — свои процессы на очередях
# 312–314. При делении у каждого слота блок из 128 портов (до двух
# воркеров по 64), все — в прежнем блоке оценщика 30000–30511.
AUTO_SLOTS = 4
AUTO_SLOT_PORTS = 128
EVAL_PORT_BASE = 30000

# Метка пакетов, которые geneva отправляет сама: та же, что zapret-gui
# исключает из правил nfqws2 (docs/INTEGRATION.md geneva_c).
MARK = "0x20000000"

BINARY_CANDIDATES = (
    "/opt/usr/bin/geneva",
    "/opt/bin/geneva",
    "/opt/sbin/geneva",
    "/usr/bin/geneva",
    "/usr/sbin/geneva",
    "/usr/local/bin/geneva",
)

DEFAULT_RUNTIME_DIR = "/tmp/zapret-gui/geneva"

# Потолки файлов в ОЗУ: события и лог движка урезаются, когда вырастают
# больше этого (geneva открывает их с O_APPEND, обрезка безопасна).
MAX_EVENTS_BYTES = 512 * 1024
MAX_LOG_BYTES = 256 * 1024

# Сколько последних событий держать для ленты телеметрии.
FEED_SIZE = 200
# Сколько последних оценок стратегий показывать в поиске.
EVALS_SIZE = 30

# Коды возврата geneva (docs/PROTOCOL.md) человеческим языком.
EXIT_CODES = {
    0: "успешно",
    1: "ни одна стратегия не прошла",
    2: "неверные аргументы",
    3: "стратегия не разбирается",
    4: "нет прав или модулей ядра (NFQUEUE, raw-сокеты)",
    5: "правила firewall не применились",
    6: "ошибка ввода-вывода (файл, сокет)",
    7: "ресурс открывается и без обхода — подбирать нечего",
}

# Исходы пробы (docs/EVAL.md) человеческим языком.
OUTCOMES = {
    "ok": "прошла",
    "reset": "сброс соединения (RST)",
    "injected": "подмена ответа или страница блокировки",
    "connect_timeout": "соединение не установилось",
    "timeout": "соединение есть, ответа нет",
    "broken": "ответ неполный или не тот",
    "failed": "ошибка пробы",
}

# Пробы, которые предлагаем в интерфейсе. https — полная загрузка
# страницы curl'ом с локальных портов воркера (docs/EVAL.md: TLS-проба
# geneva не завершает рукопожатие, а успех должен быть полным обменом).
PROBES = ("tls", "http", "https")

LOG_LEVELS = ("error", "warn", "info", "debug", "trace")
FIREWALLS = ("auto", "nft", "iptables")
PROTOS = ("tcp", "udp", "tcp,udp")

# Границы параметров поиска: на слабом роутере большая популяция — это
# часы и сотни килобайт checkpoint'а.
# Потоков (воркеров): до GENEVA_MAX_WORKERS — столько берёт geneva_c
# (EVAL_MAX_WORKERS в src/evaluator.h); обычно хватает 16.
GENEVA_MAX_WORKERS = 32

SEARCH_LIMITS = {
    "population": (4, 500),
    "generations": (1, 500),
    "workers": (1, GENEVA_MAX_WORKERS),
    "runs": (1, 5),
    "timeout": (2, 60),
}

SEARCH_DEFAULTS = {
    "probe": "tls",
    "host": "",
    "port": 0,
    "population": 30,
    "generations": 15,
    "workers": 1,
    "runs": 1,
    "timeout": 5,
    "pause_bypass": True,
    # методы zapret2 (x-действия geneva_c 2.0) в начальной популяции:
    # по умолчанию включены — с ними подбор глубже (issue #501: стратегии
    # без них подбираются хуже или не подбираются вовсе)
    "zapret2": True,
}

_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9._@-]{1,15}$")

MAX_STRATEGY_LEN = 4096


# ───────────────────────────── пути ─────────────────────────────────

def state_dir() -> str:
    """Постоянное состояние geneva: рядом с settings.json."""
    from core.platform_dirs import config_dir
    return os.path.join(config_dir(), "state", "geneva")


def runtime_dir() -> str:
    """Живое состояние в ОЗУ (сокет, pid, события, лог)."""
    return os.environ.get("ZAPRET_GUI_GENEVA_RUNTIME") or DEFAULT_RUNTIME_DIR


def paths() -> dict:
    """Все файлы движка одним словарём — для аргументов и для тестов."""
    st, rt = state_dir(), runtime_dir()
    return {
        "state": st,
        "runtime": rt,
        "strategy": os.path.join(st, "strategy.txt"),
        "checkpoint": os.path.join(st, "search.ckpt"),
        "db": os.path.join(st, "db.jsonl"),
        "search": os.path.join(st, "search.json"),
        "candidates": os.path.join(st, "candidates.txt"),
        "seeds": os.path.join(st, "seeds.txt"),
        "socket": os.path.join(rt, "geneva.sock"),
        "run_pid": os.path.join(rt, "run.pid"),
        "run_events": os.path.join(rt, "run-events.jsonl"),
        "run_log": os.path.join(rt, "run.log"),
        "run_args": os.path.join(rt, "run.args.json"),
        "job_pid": os.path.join(rt, "job.pid"),
        "job_events": os.path.join(rt, "job-events.jsonl"),
        "job_log": os.path.join(rt, "job.log"),
        # Подбор режима «Авто» (core/geneva_auto_search): своё состояние,
        # свои checkpoint'ы на каждый сервис — ручной поиск на странице
        # (search.json, search.ckpt) он не трогает. База оценок общая:
        # цели у сервисов свои (https:<host>, replay:<ip>:<port>).
        "auto": os.path.join(st, "auto"),
        "auto_search": os.path.join(st, "auto", "search.json"),
        "auto_candidates": os.path.join(st, "auto", "candidates.txt"),
        "auto_runtime": os.path.join(rt, "auto"),
    }


def _write_atomic(path: str, text: str) -> None:
    """tmp + fsync + rename: на роутере питание пропадает когда угодно."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass
    os.replace(tmp, path)


def _read_json(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


# ─────────────────────── проверка настроек ──────────────────────────

def _as_bool(value, field: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("1", "true", "yes", "on"):
            return True
        if low in ("0", "false", "no", "off", ""):
            return False
    raise ValueError("%s: ожидается true/false" % field)


def _as_int(value, field: str, lo: int, hi: int) -> int:
    if isinstance(value, bool):
        raise ValueError("%s: ожидается целое число" % field)
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError("%s: ожидается целое число" % field)
    if not lo <= n <= hi:
        raise ValueError("%s: допустимо %d..%d" % (field, lo, hi))
    return n


def geneva_workers(n) -> str:
    """``--workers`` для geneva: не больше, чем принимает geneva_c
    (старое значение из настроек не уронит запуск)."""
    return str(max(1, min(int(n or 1), GENEVA_MAX_WORKERS)))


def normalize_ports(value) -> str:
    """``80, 443`` → ``80,443``; диапазоны ``8000-8100``; порт 1..65535."""
    s = re.sub(r"\s+", "", str(value or ""))
    if not s or not _PORTS_RE.match(s):
        raise ValueError("Порты: ожидается список вида 80,443 или "
                         "8000-8100")
    for part in s.split(","):
        bounds = [int(x) for x in part.split("-")]
        if any(not 1 <= p <= 65535 for p in bounds):
            raise ValueError("Порты: допустимо 1..65535")
        if len(bounds) == 2 and bounds[0] > bounds[1]:
            raise ValueError("Порты: диапазон %s задом наперёд" % part)
    return s


def check_strategy_text(text) -> str:
    """Первичная проверка строки стратегии до вызова ``geneva check``.

    Стратегия — одна строка: перевод строки в файле стратегии сделал бы
    из неё две, а geneva читает только первую.
    """
    s = str(text or "").strip()
    if not s:
        raise ValueError("Стратегия не задана")
    if "\n" in s or "\r" in s:
        raise ValueError("Стратегия — одна строка")
    if len(s) > MAX_STRATEGY_LEN:
        raise ValueError("Стратегия длиннее %d символов" % MAX_STRATEGY_LEN)
    # Разделитель лесов «\/» необязателен: в библиотеке Geneva стратегии
    # без входящего леса записаны и без него, geneva check его допишет.
    if not s.startswith("[") and not s.startswith("\\/"):
        raise ValueError("Стратегия Geneva начинается с триггера "
                         "«[TCP:flags:PA]…»")
    return s


def validate_settings(data: dict) -> dict:
    """Проверить и нормализовать настройки ``geneva`` (частичный PUT).

    Возвращает только переданные ключи. ``ValueError`` — с текстом для
    человека: кривые порты иначе всплыли бы только кодом 2 при запуске.
    """
    clean = {}
    if "ports" in data:
        clean["ports"] = normalize_ports(data["ports"])
    if "proto" in data:
        proto = str(data["proto"] or "").strip().lower().replace(" ", "")
        if proto not in PROTOS:
            raise ValueError("Протокол: tcp, udp или tcp,udp")
        clean["proto"] = proto
    if "iface" in data:
        iface = str(data["iface"] or "").strip()
        if iface and not _IFACE_RE.match(iface):
            raise ValueError("Некорректное имя интерфейса: %s" % iface)
        clean["iface"] = iface
    if "firewall" in data:
        fw = str(data["firewall"] or "").strip().lower()
        if fw not in FIREWALLS:
            raise ValueError("Firewall: auto, nft или iptables")
        clean["firewall"] = fw
    if "log_level" in data:
        lvl = str(data["log_level"] or "").strip().lower()
        if lvl not in LOG_LEVELS:
            raise ValueError("Уровень лога: %s" % ", ".join(LOG_LEVELS))
        clean["log_level"] = lvl
    if "first" in data:
        clean["first"] = _as_int(data["first"], "Первые N пакетов", 0, 1000)
    if "autostart" in data:
        clean["autostart"] = _as_bool(data["autostart"], "autostart")
    # ``binary`` сюда намеренно не входит: путь к программе, которую GUI
    # запускает от root, не меняется по HTTP — только в settings.json.
    return clean


def validate_search(data: dict, base: dict = None) -> dict:
    """Параметры поиска поверх сохранённых (``geneva.search``)."""
    out = dict(SEARCH_DEFAULTS)
    out.update(base or {})
    data = data or {}
    if "probe" in data:
        out["probe"] = str(data["probe"] or "").strip().lower()
    if out["probe"] not in PROBES:
        raise ValueError("Проба: %s" % ", ".join(PROBES))
    if "host" in data:
        out["host"] = str(data["host"] or "").strip().lower()
    host = out["host"]
    for prefix in ("https://", "http://"):
        if host.startswith(prefix):
            host = host[len(prefix):]
    host = host.split("/", 1)[0].rstrip(".")
    if not host or not _HOST_RE.match(host) or ".." in host:
        raise ValueError("Укажите заблокированный сайт (домен), "
                         "например rutracker.org")
    out["host"] = host
    if "port" in data:
        out["port"] = data["port"]
    port = out.get("port") or 0
    out["port"] = 0 if port in ("", None, 0, "0") else \
        _as_int(port, "Порт", 1, 65535)
    for key, (lo, hi) in SEARCH_LIMITS.items():
        if key in data:
            out[key] = data[key]
        out[key] = _as_int(out[key], key, lo, hi)
    if "pause_bypass" in data:
        out["pause_bypass"] = data["pause_bypass"]
    out["pause_bypass"] = _as_bool(out["pause_bypass"], "pause_bypass")
    if "zapret2" in data:
        out["zapret2"] = data["zapret2"]
    # умолчание True: методы zapret2 делают подбор глубже (см.
    # SEARCH_DEFAULTS), серверное False — только осознанный выбор
    out["zapret2"] = _as_bool(out.get("zapret2", True), "zapret2")
    return out


def zapret2_library() -> list:
    """TCP-методы zapret2 строками «Библиотеки»: ``country`` —
    ``zapret2``, ``test`` — TLS, HTTP или TCP (любой протокол)."""
    from core import geneva_auto as ga
    out = []
    for group, test in ((ga.X_TCP + ga.X_TCP_WIDE, "TLS"),
                        (ga.X_HTTP, "HTTP"), (ga.X_TCP_ANY, "TCP")):
        for s in group:
            out.append({"strategy": s, "rate": None, "country": "zapret2",
                        "test": test, "server_side": False, "zapret2": True,
                        "description": "Метод zapret2 (geneva_c 2.0)"})
    return out


def zapret2_seeds(params: dict) -> list:
    """Методы zapret2 для начальной популяции ручного подбора
    (EngineViewModel.Zapret2Methods AutoTuner): XTcp, для HTTP (проба
    ``http`` или порт 80) — XHttp."""
    from core import geneva_auto as ga
    http = params.get("probe") == "http" or int(params.get("port") or 0) \
        == 80
    return list(ga.X_HTTP if http else ga.X_TCP)


def fill_population(seeds, extra, size: int) -> list:
    """Файл ``--load-from`` geneva задаёт всю популяцию, а не добавку
    к ней: методы zapret2 дополняются стратегиями ``extra`` (библиотека
    Geneva) и повторами — до размера популяции из настроек."""
    out = []
    for c in list(seeds) + list(extra):
        if c and c not in out:
            out.append(c)
        if len(out) >= size:
            return out
    base = list(out) or list(seeds)
    i = 0
    while base and len(out) < size:
        out.append(base[i % len(base)])
        i += 1
    return out


def search_target(params: dict) -> str:
    """Профиль цели в базе оценок: результаты разных сайтов не мешаются."""
    return "%s:%s" % (params.get("probe", "tls"), params.get("host", ""))


# ─────────────────────── сборка аргументов ──────────────────────────

def build_run_args(binary: str, settings: dict, p: dict,
                   ext: list = None) -> list:
    """argv ``geneva run`` из настроек: один источник для UI, MCP и boot.

    ``ext`` — ключи расширений geneva_c 2.0 (:func:`geneva_ext.argv`):
    ``--ext`` и фейки zapret2 сразу после команды, для x-стратегии.
    """
    args = [binary, "run"] + list(ext or []) + [
            "-f", p["strategy"],
            "-p", normalize_ports(settings.get("ports") or "80,443"),
            "--proto", settings.get("proto") or "tcp",
            "-q", str(int(settings.get("queue") or RUN_QUEUE)),
            "--mark", MARK,
            "--firewall", settings.get("firewall") or "auto",
            "-c", "unix:" + p["socket"],
            "-e", p["run_events"],
            "--stats-interval", "30",
            "-l", settings.get("log_level") or "info",
            "--log-file", p["run_log"],
            "--quiet"]
    iface = (settings.get("iface") or "").strip()
    if iface:
        args += ["-i", iface]
    first = int(settings.get("first") or 0)
    if first > 0:
        args += ["--first", str(first)]
    return args


def fw_down_args(binary: str, run_args: list) -> list:
    """``geneva fw down`` с теми же очередью, портами и firewall, что у run.

    Нужен только после SIGKILL: geneva снимает правила сам на любом
    выходе, кроме убийства.
    """
    keep = {"-p", "--proto", "-q", "--firewall", "-i", "--mark"}
    out = [binary, "fw", "down"]
    i = 2
    while i < len(run_args):
        a = run_args[i]
        if a in keep and i + 1 < len(run_args):
            out += [a, run_args[i + 1]]
            i += 2
            continue
        i += 1
    return out


def _probe_args(params: dict) -> list:
    probe = params["probe"]
    host = params["host"]
    port = int(params.get("port") or 0)
    if probe == "https":
        url = "https://%s%s/" % (host, (":%d" % port) if port else "")
        cmd = ("curl -sf -o /dev/null --max-time %d --local-port {lports} %s"
               % (int(params["timeout"]) + 5, url))
        return ["--probe", "exec", "--cmd", cmd,
                "--timeout", str(int(params["timeout"]) + 10)]
    args = ["--probe", probe, "--host", host,
            "--timeout", str(int(params["timeout"]))]
    if port:
        args += ["--port", str(port)]
    return args


def build_evolve_args(binary: str, params: dict, p: dict,
                      resume: bool = False, ext: list = None) -> list:
    """argv ``geneva evolve`` с checkpoint и базой в постоянном каталоге.

    ``ext`` — :func:`geneva_ext.evolve_argv` (geneva_c 2.0.1, ``ext_xgen``)."""
    args = [binary, "evolve"] + list(ext or []) + _probe_args(params) + [
        "--population", str(params["population"]),
        "--generations", str(params["generations"]),
        "--workers", geneva_workers(params["workers"]),
        "--runs", str(params["runs"]),
        "-q", str(EVAL_QUEUE),
        "--mark", MARK,
        "--checkpoint", p["checkpoint"],
        "--db", p["db"],
        "--target", search_target(params),
        "-e", p["job_events"],
        "--log-file", p["job_log"],
        "--quiet"]
    if resume:
        args.append("--resume")
    elif p.get("seeds_file"):
        args += ["--load-from", p["seeds_file"]]
    return args


def build_eval_args(binary: str, params: dict, p: dict,
                    ext: list = None) -> list:
    """argv ``geneva eval`` для списка стратегий (файл ``candidates``)."""
    return [binary, "eval"] + list(ext or []) + _probe_args(params) + [
        "-f", p["candidates"],
        "--workers", geneva_workers(params["workers"]),
        "--runs", str(params["runs"]),
        "-q", str(EVAL_QUEUE),
        "--mark", MARK,
        "-e", p["job_events"],
        "--log-file", p["job_log"],
        "--quiet"]


AUTO_JOB_LIMITS = {
    "population": (4, 200),
    "generations": (1, 200),
    "workers": (1, GENEVA_MAX_WORKERS),
    "timeout": (2, 60),
}


def validate_auto_job(params: dict) -> dict:
    """Параметры задания «Авто»: проба — команда от zapret-gui (``exec``)
    или ответы самого zapret-gui (``external``, geneva_c 1.2),
    остальное — в пределах ``AUTO_JOB_LIMITS``."""
    out = {}
    probe = str(params.get("probe") or "exec")
    if probe not in ("exec", "external"):
        raise ValueError("auto: проба")
    out["probe"] = probe
    cmd = str(params.get("cmd") or "")
    if probe == "external":
        cmd = ""
    elif not cmd or "\n" in cmd or "\r" in cmd or len(cmd) > 2048:
        raise ValueError("auto: команда пробы")
    out["cmd"] = cmd
    target = str(params.get("target") or "")
    if not target or not re.match(r"^[A-Za-z0-9:.\[\]_-]{1,300}$", target):
        raise ValueError("auto: цель в базе оценок")
    out["target"] = target
    protos = str(params.get("protos") or "TCP")
    if not re.match(r"^[A-Z]{2,6}(,[A-Z]{2,6}){0,5}$", protos):
        raise ValueError("auto: --protos")
    out["protos"] = protos
    for key, (lo, hi) in AUTO_JOB_LIMITS.items():
        if key in params:
            out[key] = _as_int(params[key], key, lo, hi)
    out.setdefault("population", 20)
    out.setdefault("generations", 10)
    out.setdefault("workers", 1)
    out.setdefault("timeout", 20)
    ckpt = str(params.get("checkpoint") or "")
    out["checkpoint"] = ckpt
    out["key"] = str(params.get("key") or "")[:300]
    # База оценок своя у цели подбора «Авто» (geneva сжимает базу
    # перезаписью: два процесса один файл не делят) — только внутри
    # каталога «Авто».
    db = str(params.get("db") or "")
    if db:
        auto_dir = os.path.realpath(paths()["auto"])
        if not os.path.realpath(db).startswith(auto_dir + os.sep) or \
                not db.endswith(".jsonl"):
            raise ValueError("auto: база оценок")
    out["db"] = db
    slot = params.get("slot", 0)
    if isinstance(slot, bool) or not isinstance(slot, int) or \
            not 0 <= slot < AUTO_SLOTS:
        raise ValueError("auto: слот")
    out["slot"] = slot
    out["split"] = bool(params.get("split"))
    return out


def slot_args(params: dict) -> list:
    """Очередь и блок портов слота задачи «Авто»: слот 0 без деления —
    как раньше (очередь 311, порты geneva по умолчанию с 30000)."""
    slot = int(params.get("slot") or 0)
    args = ["-q", str(EVAL_QUEUE + slot)]
    if slot or params.get("split"):
        args += ["--local-ports",
                 str(EVAL_PORT_BASE + AUTO_SLOT_PORTS * slot)]
    return args


def _auto_refusal() -> dict:
    """Отказ одиночному ``geneva run`` и ручному подбору при «Авто»."""
    try:
        from core.geneva_auto_manager import auto_enabled
        if not auto_enabled():
            return {}
    except Exception:                               # noqa: BLE001
        return {}
    return {"ok": False, "error_code": "geneva_auto",
            "error": "Включён режим «Авто»: geneva сам подбирает и "
                     "применяет стратегии",
            "hint": "выключите «Авто» в разделе «Обход DPI», чтобы "
                    "запустить geneva с одной стратегией или подобрать её "
                    "вручную"}


def auto_group_paths(queue: int) -> dict:
    """Файлы процесса группы «Авто» — в ОЗУ, как у ``geneva run``."""
    rt = os.path.join(runtime_dir(), "auto")
    base = os.path.join(rt, "q%d" % int(queue))
    return {"dir": rt, "pid": base + ".pid", "socket": base + ".sock",
            "events": base + ".jsonl", "log": base + ".log",
            "strategy": base + ".strategy", "args": base + ".args"}


def build_auto_run_args(binary: str, queue: int, gp: dict,
                        ext: list = None) -> list:
    """argv ``geneva run`` группы: все порты и оба протокола — отбор
    трафика делают правила zapret-gui по адресам сервисов, без них в
    очередь ничего не придёт."""
    return [binary, "run"] + list(ext or []) + [
            "-f", gp["strategy"],
            "-q", str(int(queue)),
            "--firewall", "none",
            "-p", "1-65535",
            "--proto", "tcp,udp",
            "--mark", MARK,
            "-c", "unix:" + gp["socket"],
            "-e", gp["events"],
            "--stats-interval", "5",
            "-l", "info",
            "--log-file", gp["log"],
            "--quiet"]


def auto_host_paths() -> dict:
    """Файлы процесса «по имени» (:data:`core.geneva_auto.HOST_QUEUE`)
    и детектора (:data:`core.geneva_auto.OBSERVE_QUEUE`)."""
    rt = os.path.join(runtime_dir(), "auto")
    host = os.path.join(rt, "host")
    return {"dir": host, "pid": os.path.join(host, "run.pid"),
            "socket": os.path.join(rt, "host.sock"),
            "events": os.path.join(host, "events.jsonl"),
            "log": os.path.join(host, "run.log"),
            "args": os.path.join(host, "run.args"),
            "profiles": os.path.join(host, "profiles.ini"),
            "signature": os.path.join(host, "signature"),
            "exclude_ip": os.path.join(host, "exclude-ip.txt"),
            "exclude_hosts": os.path.join(host, "exclude-hosts.txt"),
            "obs_pid": os.path.join(rt, "observe.pid"),
            "obs_socket": os.path.join(rt, "observe.sock"),
            "obs_events": os.path.join(rt, "observe.jsonl"),
            "obs_log": os.path.join(rt, "observe.log")}


def host_profiles_ini(profiles, hp: dict) -> str:
    """``profiles.ini`` процесса «по имени»: профиль на стратегию, у
    каждого свой hostlist; общие исключения — адреса групп и «Не
    трогать» (geneva_c 2.0, docs/EXT.md «Файл профилей»)."""
    from core import geneva_auto as ga
    out = ["# geneva-auto: стратегии по имени сайта (zapret-gui)"]
    for i, prof in enumerate(profiles):
        d = hp["dir"]
        out += ["[profile p%d]" % i]
        if prof["udp"]:
            out += ["filter-udp = %d" % ga.HOST_UDP_PORT,
                    "filter-l7 = quic"]
        else:
            out += ["filter-tcp = %s" % ",".join(
                str(x) for x in ga.HOST_TCP_PORTS), "filter-l7 = tls,http"]
        out += ["hostlist = %s" % os.path.join(d, "hosts-%d.txt" % i),
                "hostlist-exclude = %s" % hp["exclude_hosts"],
                "ipset-exclude = %s" % hp["exclude_ip"],
                "strategy-file = %s" % os.path.join(d, "strategy-%d.txt" % i)]
    return "\n".join(out) + "\n"


def build_host_run_args(binary: str, hp: dict, udp: bool,
                        ext: list) -> list:
    """argv процесса «по имени»: правила ставит zapret-gui (своя очередь),
    имя берётся из ClientHello, а у следующего соединения к тому же
    адресу — из кэша (``--ext-ipcache-hostname``)."""
    from core import geneva_auto as ga
    ports = ",".join(str(x) for x in ga.HOST_TCP_PORTS)
    return [binary, "run"] + list(ext or ["--ext"]) + [
        "--ext-profile", hp["profiles"],
        "-p", ports, "--proto", "tcp,udp" if udp else "tcp",
        "-q", str(ga.HOST_QUEUE), "--firewall", "none",
        "--mark", MARK,
        "-c", "unix:" + hp["socket"],
        "-e", hp["events"], "--stats-interval", "30",
        "-l", "info", "--log-file", hp["log"], "--quiet",
        "--ext-ipcache-hostname"]


def auto_engine_paths() -> dict:
    """Файлы процесса профилей «Авто» (один ``geneva run`` на все
    стратегии, очередь 340 и её воркеры)."""
    rt = os.path.join(runtime_dir(), "auto")
    d = os.path.join(rt, "engine")
    return {"dir": d, "pid": os.path.join(rt, "engine.pid"),
            "socket": os.path.join(rt, "engine.sock"),
            "events": os.path.join(rt, "engine.jsonl"),
            "log": os.path.join(rt, "engine.log"),
            "args": os.path.join(rt, "engine.args"),
            "profiles": os.path.join(d, "profiles.ini"),
            "signature": os.path.join(d, "signature"),
            # Стратегии, с которыми процесс запущен: по ним видно, что
            # меняется командой управления, а что только стартом.
            "strategies": os.path.join(d, "engine.json")}


def auto_profiles_ini(profiles, ep: dict) -> str:
    """``profiles.ini`` процесса профилей: профиль на стратегию, у каждого
    свой список адресов (``--ipset``) и порт-фильтр сервера.

    Цели по локальному порту (пиры) адресов сервера не знают: их профиль
    берёт tcp целиком (``filter-tcp = 1-65535``), а udp отдаёт правилу
    по кортежу conntrack: geneva отвергает профиль без фильтра протокола,
    так что «все порты» можно назвать только для одного из двух.
    """
    out = ["# geneva-auto: профили «Авто» (zapret-gui)",
           "# профиль на стратегию; отбор — своим ipset-файлом"]
    for i, p in enumerate(profiles):
        d = ep["dir"]
        name = getattr(p, "name", "") or "p%d" % (i + 1)
        tcp = getattr(p, "tcp_ports", "") or ""
        udp = getattr(p, "udp_ports", "") or ""
        if not tcp and not udp:
            # Профиль без порт-фильтра geneva считает «на все порты» и
            # отвергает при -p; пусть берёт все порты одного протокола
            # (пир/DHT), а второй не называем вовсе — geneva сама
            # запрещает протокол без фильтра.
            if getattr(p, "port_proto", "tcp") == "udp":
                udp = "1-65535"
            else:
                tcp = "1-65535"
        out.append("[profile %s]" % name)
        if tcp:
            out.append("filter-tcp = %s" % tcp)
        if udp:
            out.append("filter-udp = %s" % udp)
        if getattr(p, "addresses", None):
            out.append("ipset = %s" % os.path.join(d, "ips-%d.txt" % i))
        out.append("strategy-file = %s" % os.path.join(d, "strategy-%d.txt" % i))
    return "\n".join(out) + "\n"


def build_auto_engine_args(binary: str, ep: dict, workers: int,
                           ext: list) -> list:
    """argv процесса профилей: ``--ext-workers N`` даёт N потоков и
    очередей 340..340+N-1, правила ставит zapret-gui (``--firewall
    none``), порты — все: отбирают профили своими ipset и порт-фильтрами.

    ``-f``/стратегия команды здесь не передаётся: иначе geneva сделала бы
    из неё профиль 1, который ловит всё раньше файла профилей.

    Потоки ограничены только пределом движка
    (:data:`core.geneva_auto.ENGINE_WORKERS_MAX`, ``--ext-workers`` 1–64):
    очередь «по имени» и детектор стоят сразу за диапазоном профилей.
    """
    from core import geneva_auto as ga
    workers = max(1, min(int(workers or 1), ga.ENGINE_WORKERS_MAX))
    return [binary, "run"] + list(ext or ["--ext"]) + [
        "--ext-profile", ep["profiles"],
        "--ext-workers", str(workers),
        "-q", str(ga.QUEUE_BASE),
        "--firewall", "none",
        "-p", "1-65535", "--proto", "tcp,udp",
        "--mark", MARK,
        "-c", "unix:" + ep["socket"],
        "-e", ep["events"], "--stats-interval", "5",
        "-l", "info", "--log-file", ep["log"], "--quiet"]


def build_observe_args(binary: str, hp: dict) -> list:
    """argv детектора geneva (``--ext-auto observe``): трафик не меняет,
    движок берёт только порт discard; NFLOG-правила ставит и снимает
    сама geneva."""
    from core import geneva_auto as ga
    return [binary, "run", "--ext", "--ext-auto", "observe", "-s", "\\/",
            "-p", str(ga.OBSERVE_PORT), "--proto", "tcp",
            "-q", str(ga.OBSERVE_QUEUE), "--mark", MARK,
            "-c", "unix:" + hp["obs_socket"],
            "-e", hp["obs_events"], "--stats-interval", "60",
            "-l", "info", "--log-file", hp["obs_log"], "--quiet"]


def _read_args(path: str) -> list:
    """argv процесса, записанный при запуске (JSON), иначе пусто."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            args = json.load(f)
    except (OSError, ValueError):
        return []
    return args if isinstance(args, list) else []


def _queue_matches(pid, queue: int) -> bool:
    """Слушает ли живой процесс ``pid`` очередь ``queue`` (по argv).

    Номер очереди «по имени» и детектора зависит от предела потоков
    процесса профилей, а подпись процесса от очереди не зависит: без
    этой проверки процесс пережил бы смену номера и слушал бы чужую
    очередь. Нет ``/proc`` — верим подписи (так же, как :func:`pid_alive`).
    """
    if not pid:
        return False
    try:
        with open("/proc/%d/cmdline" % int(pid), "rb") as f:
            words = f.read().split(b"\0")
    except OSError:
        return True
    try:
        i = words.index(b"-q")
    except ValueError:
        return True                      # очереди в argv нет — не наша забота
    try:
        return int(words[i + 1]) == int(queue)
    except (IndexError, ValueError):
        return True


def _wait_ready_events(proc, events_path: str, timeout: float) -> bool:
    """Ждать события ``ready`` в файле событий процесса (или его выхода)."""
    reader = EventReader(events_path)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if any(ev.get("ev") == "ready" for ev in reader.read_new()):
            return True
        if proc.poll() is not None:
            return False
        time.sleep(0.1)
    return False


def _auto_probe_args(params: dict) -> list:
    """Проба заданий «Авто»: ``external`` — отвечает zapret-gui
    (:class:`ExternalAnswerer`), иначе — команда ``exec``."""
    if params.get("probe") == "external":
        return ["--probe", "external"]
    return ["--probe", "exec", "--cmd", params["cmd"],
            "--timeout", str(params["timeout"]),
            "--injected-contains", "INJECTED"]


def build_auto_eval_args(binary: str, params: dict, p: dict,
                         ext: list = None) -> list:
    """``geneva eval`` быстрых кандидатов «Авто»: проба с локальных
    портов воркеров, воркеры параллельно."""
    return [binary, "eval"] + list(ext or []) + _auto_probe_args(params) + [
            "-f", p["auto_candidates"],
            "--workers", geneva_workers(params["workers"]),
            "--runs", "1"] + slot_args(params) + [
            "--mark", MARK,
            "-e", p["job_events"],
            "--log-file", p["job_log"],
            "--quiet"]


def build_auto_evolve_args(binary: str, params: dict, p: dict,
                           resume: bool = False, ext: list = None) -> list:
    """``geneva evolve`` для одного сервиса «Авто»: свой checkpoint,
    общая база оценок с целью сервиса, ``--protos`` по транспорту;
    ``ext`` — как у :func:`build_evolve_args`."""
    args = [binary, "evolve"] + list(ext or []) + _auto_probe_args(params) + [
            "--protos", params["protos"],
            "--population", str(params["population"]),
            "--generations", str(params["generations"]),
            "--workers", geneva_workers(params["workers"]),
            "--runs", "1"] + slot_args(params) + [
            "--mark", MARK,
            "--checkpoint", params["checkpoint"],
            "--db", params.get("db") or p["db"],
            "--target", params["target"],
            "-e", p["job_events"],
            "--log-file", p["job_log"],
            "--quiet"]
    if resume:
        args.append("--resume")
    return args


# ─────────────────────── события и телеметрия ───────────────────────

def parse_event(line: str):
    """Строка JSON Lines → событие или ``None`` (мусор и чужие строки)."""
    line = (line or "").strip()
    if not line.startswith("{"):
        return None
    try:
        ev = json.loads(line)
    except ValueError:
        return None
    if not isinstance(ev, dict) or not isinstance(ev.get("ev"), str):
        return None
    return ev


def outcome_text(outcome: str) -> str:
    return OUTCOMES.get(outcome or "", outcome or "—")


def exit_text(code) -> str:
    try:
        return EXIT_CODES.get(int(code), "код %s" % code)
    except (TypeError, ValueError):
        return "код %s" % code


# Отказ по NFLOG в логе geneva: ядро отказало в привязке к группе. Без
# подсистемы nfnetlink_log это EINVAL — «Invalid argument» (nfnetlink_rcv_msg:
# request_module() не нашёл модуль → -EINVAL). Права сюда не относятся: без
# CAP_NET_ADMIN пришёл бы EPERM, и текст был бы «Operation not permitted».
_NFLOG_BIND = "cannot bind nflog group"


def nflog_refused(text: str) -> bool:
    """В логе geneva — отказ по NFLOG (нет подсистемы ``nfnetlink_log``)?

    Ловим по тексту, а не по коду выхода: движок кладёт причину в
    ``engine: …`` строку, а код — «ни одна стратегия не прошла» (exit 1),
    по которому не понять, чья это беда.

    «Device or resource busy» — не наш случай: группу уже читает другая
    программа (апстрим сам помечает это ``(another program reads this
    group)``). Модуль тут ни при чём, и отключать детектор навсегда нельзя.
    """
    low = str(text or "").lower()
    if _NFLOG_BIND not in low:
        return False
    # EBUSY апстрим помечает своим текстом: группу читает другая программа
    return "busy" not in low and "another program" not in low


def nflog_available() -> bool:
    """Работает ли подсистема NFLOG сейчас (``/proc/net/netfilter/nfnetlink_log``).

    Модуль могли поставить кнопкой уже после того, как детектор отключился:
    тогда запрет нужно снять, не дожидаясь перезапуска режима.
    """
    try:
        from core.diagnostics import _check_nflog_available
        return _check_nflog_available()
    except Exception:                               # noqa: BLE001
        return False


def _short(strategy: str, limit: int = 90) -> str:
    s = str(strategy or "")
    return s if len(s) <= limit else s[:limit - 1] + "…"


def describe_event(ev: dict, total_generations: int = 0):
    """Событие → ``(уровень, текст)`` для ленты телеметрии или ``None``.

    Уровни — как у остальной ленты GUI: ``info``, ``ok``, ``warn``,
    ``error``. ``stats`` и ``eval`` в ленту не идут: первые — это
    счётчики карточки, вторые — таблица оценок, иначе они бы заслонили
    всё остальное.
    """
    kind = ev.get("ev")
    if kind == "start":
        mode = ev.get("mode")
        if mode == "run":
            return ("info", "Движок запущен: очередь %s, порты %s"
                    % (ev.get("queue", "?"), ev.get("ports", "?")))
        if mode == "evolve":
            if ev.get("resume"):
                return ("info", "Подбор продолжен с сохранённого места")
            return ("info", "Подбор запущен: популяция %s, поколений %s"
                    % (ev.get("population", "?"),
                       ev.get("generations", "?")))
        return ("info", "Запуск geneva (%s)" % (mode or "?"))
    if kind == "ready":
        fw = ev.get("firewall") or "?"
        return ("ok", "Перехват включён: правила %s стоят, пакеты идут "
                      "через geneva" % fw)
    if kind == "strategy":
        return ("info", "Стратегия установлена: %s"
                % _short(ev.get("strategy")))
    if kind == "state":
        return ("warn" if ev.get("state") == "paused" else "info",
                "Движок на паузе: пакеты идут без изменений"
                if ev.get("state") == "paused" else "Движок снят с паузы")
    if kind == "baseline":
        if ev.get("blocked"):
            return ("info", "Проверка без обхода: ресурс заблокирован (%s)"
                    " — ищем стратегию" % outcome_text(ev.get("outcome")))
        return ("warn", "Проверка без обхода: ресурс открывается — "
                        "подбирать нечего")
    if kind == "generation":
        gen = int(ev.get("gen", 0)) + 1
        of = (" из %d" % total_generations) if total_generations else ""
        best = ev.get("best_fitness")
        return ("ok" if (best or 0) > 0 else "info",
                "Поколение %d%s: лучший фитнес %s, средний %s, "
                "уникальных стратегий %s"
                % (gen, of, best, ev.get("avg_fitness"),
                   ev.get("unique")))
    if kind == "result":
        best = [b for b in (ev.get("best") or [])
                if (b.get("avg_fitness") or 0) > 0]
        if best:
            return ("ok", "Подбор закончен: рабочих стратегий — %d, лучшая "
                          "с фитнесом %s" % (len(best),
                                              best[0].get("avg_fitness")))
        return ("warn", "Подбор закончен: рабочих стратегий не нашлось")
    if kind == "error":
        return ("error", "Ошибка (%s): %s" % (ev.get("where", "?"),
                                             ev.get("message", "")))
    if kind == "exit":
        code = ev.get("code", 0)
        reason = ev.get("reason", "")
        reasons = {"signal": "остановлен", "control": "остановлен командой",
                   "duration": "истекло время", "error": "ошибка",
                   "done": "закончил", "not_blocked": "ресурс не "
                   "заблокирован"}
        level = "info" if code in (0, None) or reason in (
            "signal", "control") else "warn"
        return (level, "geneva завершился: %s (%s)"
                % (reasons.get(reason, reason or "—"), exit_text(code)))
    if kind == "dropped":
        return ("warn", "Потеряно событий: %s" % ev.get("count"))
    return None


def fitness_verdict(fitness) -> str:
    """Фитнес — число, а человеку нужно «работает или нет»."""
    try:
        f = float(fitness)
    except (TypeError, ValueError):
        return "unknown"
    return "works" if f > 0 else "fails"


class EventReader:
    """Инкрементальное чтение файла событий с запоминанием смещения.

    Файл в ОЗУ урезается (geneva пишет с O_APPEND), поэтому смещение
    больше размера означает «файл начали заново» — читаем с нуля.
    """

    def __init__(self, path: str):
        self.path = path
        self.offset = 0
        self._partial = ""

    def reset(self):
        self.offset = 0
        self._partial = ""

    def read_new(self) -> list:
        try:
            size = os.path.getsize(self.path)
        except OSError:
            return []
        if size < self.offset:
            self.reset()
        if size == self.offset:
            return []
        try:
            with open(self.path, "r", encoding="utf-8",
                      errors="replace") as f:
                f.seek(self.offset)
                chunk = f.read()
                self.offset = f.tell()
        except OSError:
            return []
        text = self._partial + chunk
        lines = text.split("\n")
        self._partial = lines.pop()       # недописанная строка — потом
        out = []
        for line in lines:
            ev = parse_event(line)
            if ev is not None:
                out.append(ev)
        return out


def external_answer(req_id, result) -> str:
    """Строка ответа на ``eval_request`` (docs/EVAL.md geneva_c):
    ``result`` — ``(fitness, detail)`` или ``bool``."""
    if isinstance(result, bool):
        ans = {"id": req_id, "ok": result}
    else:
        fit, detail = result
        ans = {"id": req_id, "fitness": float(fit),
               "detail": str(detail or "")[:200]}
    return json.dumps(ans, ensure_ascii=False) + "\n"


class ExternalAnswerer:
    """Контроллер ``--probe external``: читает ``eval_request`` из файла
    событий задания и отвечает в stdin процесса.

    Каждый запрос пробуется в своём потоке (до ``workers`` разом): с
    geneva_c 1.2 запросы воркеров приходят одновременно, ответы идут по
    ``id`` в любом порядке. ``probe(lports)`` → ``(fitness, detail)``;
    исключение пробы — ``failed`` (−400), а не зависший воркер. Поток
    выходит вместе с процессом; stdin закрывается — geneva останавливает
    поиск.
    """

    POLL = 0.05

    def __init__(self, proc, events_path: str, probe, workers: int = 1,
                 with_strategy: bool = False, poll=None):
        self._proc = proc
        self._probe = probe
        # опрос потомка — через _poll_proc: параллельный реап из
        # _job_pid/слота ловит ECHILD и кэширует фантомный код 0
        self._poll = (lambda: poll(proc)) if poll else proc.poll
        # ``probe(lports, strategy)``: итоговая проверка пишет вердикт
        # каждой стратегии
        self._with_strategy = with_strategy
        self._reader = EventReader(events_path)
        self._sem = threading.Semaphore(max(1, int(workers or 1)) + 1)
        self._wlock = threading.Lock()
        # видно на странице: сколько проб идёт сейчас и сколько отвечено
        self.workers = max(1, int(workers or 1))
        self.inflight = 0
        self.answered = 0
        self._seen = set()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="geneva-external")

    def start(self) -> "ExternalAnswerer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            for ev in self._reader.read_new():
                if ev.get("ev") != "eval_request":
                    continue
                rid = ev.get("id")
                if rid in self._seen:
                    continue
                self._seen.add(rid)
                self._sem.acquire()
                threading.Thread(target=self._answer,
                                 args=(rid, str(ev.get("lports") or ""),
                                       str(ev.get("strategy") or "")),
                                 daemon=True,
                                 name="geneva-external-probe").start()
            if self._poll() is not None:
                break
            self._stop.wait(self.POLL)
        self._close()

    def _answer(self, rid, lports: str, strategy: str = "") -> None:
        with self._wlock:
            self.inflight += 1
        try:
            try:
                res = self._probe(lports, strategy) \
                    if self._with_strategy else self._probe(lports)
            except Exception as e:                  # noqa: BLE001
                res = (-400, "failed: %s" % e)
            self._write(external_answer(rid, res))
        finally:
            with self._wlock:
                self.inflight -= 1
                self.answered += 1
            self._sem.release()

    def counters(self) -> dict:
        """``{"probing", "workers", "checked"}``: идущие пробы (не больше
        числа воркеров), их предел и отвеченные; после выхода geneva
        идущих нет."""
        with self._wlock:
            probing = min(self.inflight, self.workers) \
                if self._poll() is None else 0
            return {"probing": probing, "workers": self.workers,
                    "checked": self.answered}

    def _write(self, line: str) -> None:
        with self._wlock:
            f = self._proc.stdin
            if f is None or f.closed:
                return
            try:
                f.write(line.encode("utf-8"))
                f.flush()
            except (OSError, ValueError):
                pass

    def _close(self) -> None:
        with self._wlock:
            f = self._proc.stdin
            try:
                if f is not None and not f.closed:
                    f.close()
            except OSError:
                pass


def trim_file(path: str, limit: int) -> bool:
    """Обнулить файл в ОЗУ, если он перерос ``limit`` (O_APPEND у писателя)."""
    try:
        if os.path.getsize(path) > limit:
            with open(path, "r+b") as f:
                f.truncate(0)
            return True
    except OSError:
        pass
    return False


def tail_lines(path: str, lines: int = 100) -> list:
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 64 * 1024))
            data = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    return data.splitlines()[-max(1, lines):]


# ─────────────────────── управляющий сокет ──────────────────────────

class ControlError(RuntimeError):
    """Сокет недоступен или ответ не пришёл."""


def control_request(sock_path: str, cmd: str, timeout: float = 2.0,
                    **params) -> dict:
    """Один запрос в управляющий сокет ``geneva run`` (построчный JSON).

    Ответ отличается от события полем ``ok``; события (если кто-то
    подписал это соединение) пропускаем, сверяя ``id``.
    """
    if not hasattr(socket, "AF_UNIX"):
        raise ControlError("unix-сокеты недоступны на этой платформе")
    req = dict(params)
    req["id"] = 1
    req["cmd"] = cmd
    payload = (json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        try:
            s.connect(sock_path)
            s.sendall(payload)
        except OSError as e:
            raise ControlError("сокет %s: %s" % (sock_path, e))
        buf = b""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            except OSError as e:
                raise ControlError("чтение ответа: %s" % e)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                try:
                    msg = json.loads(line.decode("utf-8", "replace"))
                except ValueError:
                    continue
                if isinstance(msg, dict) and "ok" in msg and \
                        msg.get("id") in (1, None):
                    return msg
        raise ControlError("geneva не ответил на «%s»" % cmd)
    finally:
        try:
            s.close()
        except OSError:
            pass


# ─────────────────────────── процессы ───────────────────────────────

def _read_pid(path: str):
    try:
        with open(path) as f:
            v = f.read().strip()
        return int(v) if v.isdigit() else None
    except OSError:
        return None


def _write_pid(path: str, pid: int) -> None:
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(str(pid))
    except OSError:
        pass


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def _pid_cmdline(pid: int) -> str:
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            return f.read().replace(b"\0", b" ").decode("utf-8", "replace")
    except OSError:
        return ""


# Реап потомка: параллельные waitpid по одному pid ловят ECHILD и на
# миг читают код 0 — опрос процесса задания и слотов «Авто» сводим
# сюда. Движок host-run и его монитор живут в одном потоке и в
# защите не нуждаются.
_REAP_LOCK = threading.Lock()


def _poll_proc(proc):
    """Опрос/реап потомка под _REAP_LOCK (см. комментарий у замка)."""
    with _REAP_LOCK:
        return proc.poll()


def pid_alive(pid, subcommand: str = "") -> bool:
    """Жив ли процесс и наш ли он (geneva с нужной подкомандой).

    Без сверки cmdline pid-файл из ОЗУ мог бы указать на чужой процесс,
    получивший тот же номер после падения geneva.
    """
    if not pid:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    except OSError:
        return False
    # Зомби (наш же потомок, ещё не прибранный) — уже не работает.
    try:
        with open("/proc/%d/stat" % pid) as f:
            if ") Z" in f.read(512):
                return False
    except OSError:
        pass
    cmd = _pid_cmdline(pid)
    if not cmd.strip():
        return True                      # /proc нет — верим pid'у
    words = cmd.split()
    if not words or "geneva" not in os.path.basename(words[0]):
        return False
    return not subcommand or (len(words) > 1 and words[1] == subcommand)


def _spawn(args: list, log_path: str,
           stdin_pipe: bool = False) -> subprocess.Popen:
    """Запустить отдельным сеансом: процесс переживает перезапуск GUI.

    ``stdin_pipe`` — ответы внешней пробы идут в stdin: такой процесс
    перезапуск GUI не переживёт (stdin закроется, geneva остановит
    поиск, checkpoint останется)."""
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    out = open(log_path, "ab")
    try:
        return subprocess.Popen(args, stdin=subprocess.PIPE if stdin_pipe
                                else subprocess.DEVNULL, stdout=out,
                                stderr=subprocess.STDOUT,
                                start_new_session=True, close_fds=True)
    finally:
        out.close()


def _terminate(pid: int, subcommand: str, wait: float = 10.0) -> bool:
    """SIGTERM и ожидание; True — процесс вышел сам (правила сняты)."""
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return True
    deadline = time.time() + wait
    while time.time() < deadline:
        _reap(pid)
        if not pid_alive(pid, subcommand):
            return True
        time.sleep(0.2)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    _reap(pid)
    return False


def _reap(pid: int) -> None:
    """Прибрать зомби своего потомка (после перезапуска GUI — не наш)."""
    try:
        os.waitpid(pid, os.WNOHANG)
    except (ChildProcessError, OSError):
        pass


# ─────────────────────────── менеджер ───────────────────────────────

def _cfg():
    from core.config_manager import get_config_manager
    return get_config_manager()


def run_settings(cfg=None) -> dict:
    """Настройки ``geneva run`` из settings.json с умолчаниями."""
    cfg = cfg or _cfg()

    def g(key, default):
        return cfg.get("geneva", key, default=default)

    return {
        "binary": g("binary", ""),
        "strategy": g("strategy", ""),
        "strategy_source": g("strategy_source", ""),
        "ports": g("ports", "80,443"),
        "proto": g("proto", "tcp"),
        "iface": g("iface", ""),
        "queue": g("queue", RUN_QUEUE),
        "firewall": g("firewall", "auto"),
        "first": g("first", 0),
        "log_level": g("log_level", "info"),
        "autostart": g("autostart", False),
    }


class GenevaManager:
    """Синглтон: движок ``geneva run`` и задачи подбора/проверки."""

    def __init__(self):
        self._lock = threading.RLock()
        self._version_cache = {}
        self._library_cache = None
        self._run_proc = None
        self._job_proc = None
        self._run_reader = None
        self._run_feed = deque(maxlen=FEED_SIZE)
        self._run_last_stats = {}
        self._job_reader = None
        self._job_feed = deque(maxlen=FEED_SIZE)
        self._job_evals = deque(maxlen=EVALS_SIZE)
        self._job_state = {}
        self._monitor = None
        self._monitor_stop = threading.Event()
        self._fw_checked = 0.0
        # Правила видели хоть раз с этого запуска: только тогда их
        # пропажа — повод перезапускать (иначе вечный перезапуск там,
        # где проверить правила нельзя).
        self._fw_seen = False
        self._auto_state = {}
        self._auto_procs = {}
        # запусков процесса «по имени»: перезапуск за время проверки
        # связанных ресурсов виден и при повторе pid
        self._host_gen = 0
        # Детектор недоступен до конца сеанса режима: "" — доступен,
        # "no_nflog" — нет модуля ядра nfnetlink_log (см. auto_observer_ensure)
        self._obs_disabled = ""
        # Попытка подгрузить модуль NFLOG через modprobe — одна за сеанс:
        # она нужна там, где модуль есть, но не загружен (Linux, Keenetic)
        self._nflog_load_tried = False
        self._job_answerer = None

    # ─────── бинарник ───────

    def find_binary(self) -> str:
        configured = str(_cfg().get("geneva", "binary", default="") or "")
        for p in ((configured,) if configured else ()) + BINARY_CANDIDATES:
            if p and os.path.isfile(p) and os.access(p, os.X_OK):
                return p
        found = shutil.which("geneva")
        return found or ""

    def version_info(self, binary: str = "") -> dict:
        """``geneva version --json`` с кэшем по mtime/размеру файла."""
        binary = binary or self.find_binary()
        if not binary:
            return {}
        try:
            st = os.stat(binary)
            key = (binary, int(st.st_mtime), st.st_size)
        except OSError:
            key = (binary, 0, 0)
        cached = self._version_cache.get(key)
        if cached is not None:
            return cached
        try:
            r = subprocess.run([binary, "version", "--json"],
                               capture_output=True, text=True, timeout=5,
                               stdin=subprocess.DEVNULL)
            info = json.loads((r.stdout or "").strip() or "{}")
        except (OSError, subprocess.SubprocessError, ValueError):
            return {}
        if not isinstance(info, dict) or "proto" not in info:
            return {}
        self._version_cache = {key: info}
        return info

    def detect(self) -> dict:
        binary = self.find_binary()
        if not binary:
            return {"installed": False, "binary": "", "version": "",
                    "proto_ok": False,
                    "hint": "geneva не установлен: кнопка «Установить» "
                            "скачает сборку из релиза avatarDD/geneva_c"}
        info = self.version_info(binary)
        proto = info.get("proto")
        out = {"installed": True, "binary": binary,
               "version": info.get("version", ""), "proto": proto,
               "arch": info.get("arch", ""),
               "features": info.get("features") or [],
               "proto_ok": proto == PROTO}
        # x-стратегии (geneva_c 2.0, --ext): импорт из Zapret2_AutoTuner
        out["ext"] = geneva_ext.FEATURE in out["features"]
        if not info:
            out["hint"] = self._broken_binary_hint(binary)
        elif proto != PROTO:
            out["hint"] = ("версия протокола %s, а zapret-gui понимает %d: "
                           "обновите geneva или zapret-gui" % (proto, PROTO))
        elif "nfqueue" not in out["features"]:
            out["hint"] = "сборка без NFQUEUE: движок на этой системе не "\
                          "заработает"
        return out

    def _broken_binary_hint(self, binary: str) -> str:
        """Чем именно плох бинарник, который не ответил на `version --json`.

        С geneva_c 2.0.1 известный случай — на место движка попал
        init-скрипт из `packaging/` тарбола (в нём `geneva` лежит дважды).
        Тогда честнее сказать «это скрипт», а не «не отвечает»: второе
        звучит как сбой бинарника, а не как ошибка установки.
        """
        try:
            with open(binary, "rb") as f:
                head = f.read(2)
        except OSError:
            return "бинарник не отвечает на «geneva version --json»"
        if head == b"#!":
            return ("на месте бинарника скрипт — установите geneva заново "
                    "кнопкой «Переустановить»")
        return "бинарник не отвечает на «geneva version --json»"

    def _ready_binary(self):
        """(binary, error): бинарник, с которым можно работать."""
        det = self.detect()
        if not det["installed"]:
            return "", "geneva не установлен"
        if not det["proto_ok"]:
            return "", det.get("hint") or "несовместимый geneva"
        return det["binary"], ""

    # ─────── x-стратегии geneva_c 2.0 ───────

    def features(self, binary: str = "") -> list:
        return list(self.version_info(binary).get("features") or [])

    def ext_problem(self, strategy: str, binary: str = "",
                    names=None, features=None) -> str:
        """Почему этой geneva не запустить x-стратегию (или ``""``):
        нет geneva_c 2.0 или нет названного фейка zapret2. ``names`` и
        ``features`` — если их уже прочитали."""
        if not geneva_ext.needs_ext(strategy):
            return ""
        if names is None:
            names = [n for n, _ in geneva_ext.blob_files()]
        if features is None:
            features = self.features(binary)
        return geneva_ext.problem(strategy, features, names)

    def ext_args(self, strategies, binary: str = "") -> list:
        """``--ext`` и фейки zapret2 для команды над ``strategies``."""
        return geneva_ext.argv(strategies, self.features(binary))

    def runnable(self, strategies, binary: str = "") -> tuple:
        """``(годные, [(стратегия, почему нет)])``: x-стратегии, которые
        этой geneva не запустить, отсеиваются, а не роняют весь запуск."""
        good, bad = [], []
        names = features = None
        for s in strategies or []:
            if names is None and geneva_ext.needs_ext(s):
                # один раз на список: каталог фейков и version --json
                names = [n for n, _ in geneva_ext.blob_files()]
                features = self.features(binary)
            why = self.ext_problem(s, binary, names, features)
            if why:
                bad.append((s, why))
            else:
                good.append(s)
        return good, bad

    # ─────── разовые команды ───────

    def _run_cmd(self, args: list, timeout: int = 20, stdin: str = None):
        try:
            return subprocess.run(args, capture_output=True, text=True,
                                  timeout=timeout, input=stdin,
                                  stdin=None if stdin is not None
                                  else subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return None
        except OSError as e:
            log.warning("geneva: %s" % e, source="geneva")
            return None

    def check_strategy(self, strategy: str) -> dict:
        """``geneva check --json``: разбор и каноническая форма."""
        try:
            s = check_strategy_text(strategy)
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        binary, err = self._ready_binary()
        if not binary:
            return {"ok": False, "error": err}
        why = self.ext_problem(s, binary)
        if why:
            return {"ok": False, "error": why}
        ext = ["--ext"] if geneva_ext.needs_ext(s) else []
        r = self._run_cmd([binary, "check"] + ext + ["--json", s],
                          timeout=10)
        if r is None:
            return {"ok": False, "error": "geneva check не ответил"}
        try:
            data = json.loads((r.stdout or "").strip() or "{}")
        except ValueError:
            data = {}
        if r.returncode == 0 and data.get("ok"):
            return {"ok": True, "strategy": data.get("strategy", s),
                    "actions": data.get("actions", 0)}
        msg = data.get("error") or (r.stderr or r.stdout or "").strip()
        return {"ok": False, "error": "Стратегия не разбирается: %s"
                                      % (msg.splitlines()[-1][:300]
                                         if msg else exit_text(r.returncode))}

    def _with_exclude(self, args: list, binary: str) -> list:
        """«Не трогать» режима «Авто» — и ручному run: geneva_c 2.0 с
        ``ext_lists`` (тогда и ``--ext``). Без фичи — предупреждение в
        журнале, run идёт без исключений (отличие от эталона: там ручной
        run не стартует)."""
        try:
            from core.geneva_auto_lists import exclude_args
            from core.geneva_auto_manager import auto_settings
            excl = exclude_args(auto_settings()["exclude"])
        except Exception as e:                      # noqa: BLE001
            log.debug("geneva: «Не трогать»: %s" % e, source="geneva")
            return args
        if not excl:
            return args
        if "ext_lists" not in self.features(binary):
            log.warning("geneva: список «Не трогать» ручному обходу "
                        "передать нельзя — нужна geneva_c 2.0 (ext_lists); "
                        "обход идёт без исключений", source="geneva")
            return args
        args = list(args)
        if "--ext" not in args:
            args.insert(2, "--ext")
        return args + excl

    def library(self, refresh: bool = False, zapret2: bool = False) -> dict:
        """Готовые стратегии Geneva (``geneva library --json``).

        ``zapret2`` — и TCP-методы zapret2 (x-действия geneva_c 2.0,
        фича ``ext_xact``) с пометкой «zapret2 / TLS|HTTP|TCP», как в
        «Библиотеке» AutoTuner. Подбор «Авто» берёт их отдельно."""
        res = self._geneva_library(refresh)
        if not zapret2 or not res.get("ok"):
            return res
        binary, _ = self._ready_binary()
        if not binary or geneva_ext.FEATURE not in self.features(binary):
            return res
        return {"ok": True, "items": list(res["items"]) + zapret2_library()}

    def _geneva_library(self, refresh: bool) -> dict:
        if self._library_cache is not None and not refresh:
            return {"ok": True, "items": self._library_cache}
        binary, err = self._ready_binary()
        if not binary:
            return {"ok": False, "error": err, "items": []}
        # geneva_c 2.1+: стратегии с x-действиями — только с --ext; у
        # прежних сборок такого ключа нет (ошибка 2) — тогда без него
        items = None
        tries = [["--ext"], []] if "ext" in self.features(binary) else [[]]
        for extra in tries:
            r = self._run_cmd([binary, "library", "--json"] + extra,
                              timeout=10)
            try:
                items = json.loads(r.stdout) \
                    if r and r.returncode == 0 else None
            except ValueError:
                items = None
            if isinstance(items, list):
                break
        if not isinstance(items, list):
            return {"ok": False, "error": "geneva library не ответил",
                    "items": []}
        # «Без стратегии» (\/) — эталон из статьи, применять его нечего.
        items = [i for i in items if isinstance(i, dict)
                 and str(i.get("strategy", "")).strip() not in ("\\/", "")]
        self._library_cache = items
        return {"ok": True, "items": items}

    def db_top(self, target: str = "", limit: int = 10, db: str = "") -> dict:
        """Лучшие стратегии из базы оценок (``geneva db top --json``);
        ``db`` — своя база цели «Авто» вместо общей."""
        path = db or paths()["db"]
        if not os.path.isfile(path):
            return {"ok": True, "items": []}
        binary, err = self._ready_binary()
        if not binary:
            return {"ok": False, "error": err, "items": []}
        args = [binary, "db", "--db", path, "top", "-n",
                str(max(1, min(int(limit or 10), 50))), "--json"]
        if target:
            args += ["--target", target]
        r = self._run_cmd(args, timeout=15)
        if r is None or r.returncode != 0:
            return {"ok": False, "items": [],
                    "error": "geneva db не ответил"}
        return {"ok": True, "items": parse_db_lines(r.stdout)}

    # ─────── движок geneva run ───────

    def _run_pid(self):
        pid = _read_pid(paths()["run_pid"])
        if pid and pid_alive(pid, "run"):
            return pid
        return None

    def is_running(self) -> bool:
        return self._run_pid() is not None

    def start(self, strategy: str = "") -> dict:
        """Поднять ``geneva run`` с рабочей (или переданной) стратегией."""
        refusal = _auto_refusal()
        if refusal:
            return refusal
        with self._lock:
            if self.is_running():
                return {"ok": False, "error": "geneva уже запущен",
                        "running": True}
            if self.jobs_busy():
                return {"ok": False, "error": "идёт подбор или проверка "
                        "стратегий — дождитесь окончания или остановите"}
            # Рядом с работающим nfqws2 не поднимаемся: каждый пакет
            # прошёл бы через оба движка. Выбор движка — core/bypass_engine
            # (он ставит geneva активным ДО вызова start).
            from core.bypass_engine import is_geneva_active
            if not is_geneva_active():
                return {"ok": False, "error_code": "engine_nfqws2",
                        "error": "Обход сейчас идёт через nfqws2",
                        "hint": "выберите geneva_c движком обхода — "
                                "nfqws2 при этом остановится"}
            binary, err = self._ready_binary()
            if not binary:
                return {"ok": False, "error": err}
            settings = run_settings()
            strategy = strategy or settings["strategy"]
            if not strategy:
                return {"ok": False, "error": "Не выбрана стратегия: "
                        "возьмите её из библиотеки или найдите подбором"}
            chk = self.check_strategy(strategy)
            if not chk.get("ok"):
                return chk
            p = paths()
            try:
                _write_atomic(p["strategy"], chk["strategy"] + "\n")
                os.makedirs(p["runtime"], exist_ok=True)
            except OSError as e:
                return {"ok": False, "error": "Файл стратегии: %s" % e}
            try:
                args = build_run_args(binary, settings, p,
                                      ext=self.ext_args([chk["strategy"]],
                                                        binary))
            except ValueError as e:
                return {"ok": False, "error": str(e)}
            args = self._with_exclude(args, binary)
            # Правила от убитого процесса (SIGKILL, обрыв питания при
            # живом /tmp не бывает, но kill -9 — бывает) убираем заранее.
            self._fw_down(binary, args)
            for path in (p["run_events"],):
                trim_file(path, 0)
            self._run_reader = EventReader(p["run_events"])
            self._run_feed.clear()
            self._run_last_stats = {}
            self._fw_seen = False
            self._fw_checked = 0.0
            try:
                proc = _spawn(args, p["run_log"])
            except OSError as e:
                return {"ok": False, "error": "Запуск geneva: %s" % e}
            self._run_proc = proc
            _write_pid(p["run_pid"], proc.pid)
            try:
                _write_atomic(p["run_args"], json.dumps(args))
            except OSError:
                pass
            ready = self._wait_ready(proc, timeout=6.0)
            if proc.poll() is not None:
                _remove(p["run_pid"])
                tail = " | ".join(tail_lines(p["run_log"], 3))
                return {"ok": False,
                        "error": "geneva завершился при запуске: %s%s"
                                 % (exit_text(proc.returncode),
                                    (" — " + tail) if tail else "")}
            log.success("geneva: движок запущен (pid %d)" % proc.pid,
                        source="geneva")
            self._ensure_monitor()
            return {"ok": True, "pid": proc.pid, "ready": ready,
                    "strategy": chk["strategy"]}

    def _wait_ready(self, proc, timeout: float) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            self._pump_run()
            if any(e.get("ev") == "ready" for e in self._run_feed_raw()):
                return True
            if proc.poll() is not None:
                return False
            time.sleep(0.2)
        return False

    def _run_feed_raw(self):
        return [item["raw"] for item in self._run_feed if "raw" in item]

    def _fw_down(self, binary: str, run_args: list) -> None:
        r = self._run_cmd(fw_down_args(binary, run_args), timeout=15)
        if r is not None and r.returncode not in (0,):
            log.debug("geneva fw down: %s" % (r.stderr or "").strip(),
                      source="geneva")

    def stop(self) -> dict:
        """SIGTERM: geneva снимает свои правила сам. SIGKILL — fw down."""
        with self._lock:
            p = paths()
            pid = self._run_pid()
            if not pid:
                _remove(p["run_pid"])
                return {"ok": True, "running": False, "note": "не был запущен"}
            clean = _terminate(pid, "run")
            if not clean:
                binary = self.find_binary()
                try:
                    with open(p["run_args"]) as f:
                        run_args = json.load(f)
                except (OSError, ValueError):
                    run_args = []
                if binary and run_args:
                    self._fw_down(binary, run_args)
                log.warning("geneva не вышел по SIGTERM — убит, правила "
                            "сняты через geneva fw down", source="geneva")
            _remove(p["run_pid"])
            self._run_proc = None
            self._pump_run()
            log.info("geneva: движок остановлен", source="geneva")
            return {"ok": True, "running": False, "forced": not clean}

    def restart(self) -> dict:
        # Под замком: иначе между stop и start успеет чужой start/switch.
        with self._lock:
            self.stop()
            return self.start()

    def control(self, cmd: str, **params) -> dict:
        """Команда в управляющий сокет живого движка."""
        if not self.is_running():
            return {"ok": False, "error": "geneva не запущен"}
        try:
            return control_request(paths()["socket"], cmd, **params)
        except ControlError as e:
            return {"ok": False, "error": str(e)}

    def set_strategy(self, strategy: str, source: str = "manual",
                     apply: bool = True) -> dict:
        """Сохранить рабочую стратегию; у живого движка — без перезапуска.

        ``set_strategy`` в сокет меняет стратегию, не роняя соединений;
        ошибка разбора оставляет прежнюю — тогда и в настройки не пишем.
        """
        chk = self.check_strategy(strategy)
        if not chk.get("ok"):
            return chk
        canon = chk["strategy"]
        applied = False
        if apply and self.is_running() and \
                not geneva_ext.fits_args(canon, self._running_args()):
            # Движок поднят без расширений или без названного фейка (блобы
            # geneva читает только при запуске): через сокет стратегия не
            # заработает — перезапуск с ней, настройки — только при успехе.
            return self._restart_with(canon, source)
        if apply and self.is_running():
            res = self.control("set_strategy", strategy=canon)
            if not res.get("ok"):
                return {"ok": False, "error": "geneva не принял стратегию: "
                        "%s" % res.get("error", "?")}
            applied = True
        cfg = _cfg()
        cfg.set("geneva", "strategy", canon)
        cfg.set("geneva", "strategy_source", str(source or "manual")[:40])
        cfg.save()
        try:
            _write_atomic(paths()["strategy"], canon + "\n")
        except OSError:
            pass
        return {"ok": True, "strategy": canon, "applied_live": applied}

    def _restart_with(self, canon: str, source: str) -> dict:
        """Перезапуск живого движка с ``canon``; не вышло — прежняя
        стратегия поднимается снова, настройки не меняются."""
        with self._lock:
            if self.jobs_busy():
                return {"ok": False, "error": "идёт подбор или проверка "
                        "стратегий: для этой стратегии geneva нужно "
                        "перезапустить — дождитесь окончания"}
            self.stop()
            res = self.start(canon)
            if not res.get("ok"):
                back = self.start()
                return {"ok": False, "error": "geneva не перезапустился с "
                        "новой стратегией: %s" % res.get("error", "?"),
                        "restored": bool(back.get("ok"))}
            cfg = _cfg()
            cfg.set("geneva", "strategy", canon)
            cfg.set("geneva", "strategy_source",
                    str(source or "manual")[:40])
            cfg.save()
            return {"ok": True, "strategy": canon, "applied_live": False,
                    "restarted": True}

    def _running_args(self) -> list:
        """argv живого ``geneva run`` (из ``run_args``), иначе пусто."""
        return _read_args(paths()["run_args"])

    def _pump_run(self) -> None:
        """Дочитать события движка в ленту и запомнить последние stats."""
        p = paths()
        if self._run_reader is None:
            self._run_reader = EventReader(p["run_events"])
        for ev in self._run_reader.read_new():
            if ev.get("ev") == "stats":
                self._run_last_stats = ev
                continue
            d = describe_event(ev)
            if d:
                self._run_feed.append({"ts": ev.get("ts"), "level": d[0],
                                       "text": d[1], "raw": ev})
        if trim_file(p["run_events"], MAX_EVENTS_BYTES):
            self._run_reader.reset()
        trim_file(p["run_log"], MAX_LOG_BYTES)

    def status(self) -> dict:
        """Карточка движка: процесс, стратегия, счётчики, лента событий."""
        with self._lock:
            self._pump_run()
            settings = run_settings()
            pid = self._run_pid()
            out = {
                "running": bool(pid),
                "pid": pid,
                "strategy": settings["strategy"],
                "strategy_source": settings["strategy_source"],
                "ports": settings["ports"],
                "proto": settings["proto"],
                "queue": settings["queue"],
                "autostart": bool(settings["autostart"]),
                "events": [{"ts": e["ts"], "level": e["level"],
                            "text": e["text"]}
                           for e in list(self._run_feed)[-40:]],
            }
            stats = {}
            if pid:
                st = self.control("status", timeout=1.5)
                if st.get("ok"):
                    out["state"] = st.get("state")
                    out["firewall"] = st.get("firewall")
                    out["uptime_ms"] = st.get("uptime_ms")
                    out["live_strategy"] = st.get("strategy")
                    sres = self.control("stats", timeout=1.5)
                    if sres.get("ok"):
                        stats = sres
                else:
                    out["control_error"] = st.get("error")
            if not stats and self._run_last_stats:
                stats = self._run_last_stats
            if stats:
                out["stats"] = summarize_stats(stats)
            return out

    def read_log(self, lines: int = 200, which: str = "run") -> dict:
        p = paths()
        path = p["job_log"] if which == "job" else p["run_log"]
        return {"ok": True, "lines": tail_lines(path, max(1, min(lines,
                                                                 2000)))}

    # ─────── подбор и проверка (evolve / eval) ───────

    def _job_pid(self):
        # Пока жив наш собственный Popen, он точнее /proc: poll()
        # реапает потомка и возвращает ядерно-точный ответ, а чтение
        # /proc под нагрузкой может мигнуть (пустой cmdline зомби
        # pid_alive считает «живым») — задание навеки залипало бы
        # в «running». pid-файл и pid_alive остаются для процесса,
        # начатого до перезапуска GUI.
        proc = self._job_proc
        if proc is not None:
            return proc.pid if _poll_proc(proc) is None else None
        pid = _read_pid(paths()["job_pid"])
        if pid and (pid_alive(pid, "evolve") or pid_alive(pid, "eval")):
            return pid
        return None

    def job_running(self) -> bool:
        return self._job_pid() is not None

    def jobs_busy(self) -> bool:
        """Подбор или проверка идёт — или итоговая проверка найденного
        (``evolve`` уже вышел, а обход ещё на паузе)."""
        return self.job_running() or self.final_running()

    def search_state(self) -> dict:
        """``search.json``: параметры и итог последнего поиска."""
        return _read_json(paths()["search"])

    def _save_search_state(self, state: dict) -> None:
        # Задание «Авто» пишет своё: «Продолжить» ручного поиска на
        # странице не должно подхватить чужой checkpoint.
        key = "auto_search" if state.get("owner") == "auto" else "search"
        try:
            _write_atomic(paths()[key],
                          json.dumps(state, ensure_ascii=False, indent=1))
        except OSError as e:
            log.warning("geneva: search.json не записан: %s" % e,
                        source="geneva")

    def can_resume(self) -> bool:
        st = self.search_state()
        return (st.get("kind") == "evolve"
                and st.get("status") in ("interrupted", "stopped")
                and os.path.isfile(paths()["checkpoint"])
                and bool(st.get("params")))

    def can_extend(self) -> bool:
        """Законченный поиск можно продлить: ``--generations`` при
        ``--resume`` разрешено увеличивать (docs/EVOLVE.md), в хэш
        параметров checkpoint'а число поколений не входит."""
        st = self.search_state()
        return (st.get("kind") == "evolve" and st.get("status") == "done"
                and os.path.isfile(paths()["checkpoint"])
                and bool(st.get("params")))

    def start_search(self, params: dict = None, resume: bool = False,
                     more_generations: int = 0) -> dict:
        """Запустить ``geneva evolve`` (или продолжить сохранённый поиск)."""
        refusal = _auto_refusal() or self._final_refusal()
        if refusal:
            return refusal
        fc = (params or {}).get("final_check")
        with self._lock:
            if self.job_running():
                return {"ok": False, "error": "подбор уже идёт"}
            saved = self.search_state()
            if resume:
                extend = more_generations > 0 and self.can_extend()
                if not self.can_resume() and not extend:
                    return {"ok": False, "error": "нечего продолжать: "
                            "сохранённого поиска нет или он закончен "
                            "(законченный можно продлить more_generations)"}
                params = dict(saved["params"])
                if more_generations:
                    params["generations"] = min(
                        SEARCH_LIMITS["generations"][1],
                        int(params["generations"]) + int(more_generations))
            else:
                try:
                    base = _cfg().get("geneva", "search", default={}) or {}
                    params = validate_search(params or {}, base)
                except ValueError as e:
                    return {"ok": False, "error": str(e)}
            binary, err = self._ready_binary()
            if not binary:
                return {"ok": False, "error": err}
            if params["probe"] == "https" and not shutil.which("curl"):
                return {"ok": False, "error": "для пробы https нужен curl "
                        "(opkg install curl) — или выберите tls"}
            if isinstance(fc, bool):
                # итоговая проверка — общая с «Авто» (geneva.final_check);
                # после проверок параметров, как и geneva.search ниже
                cfg = _cfg()
                cfg.set("geneva", "final_check", fc)
                cfg.save()
            p = paths()
            if not resume:
                # Новый поиск — новый checkpoint; база оценок остаётся:
                # она засевает популяцию лучшими находками той же цели.
                _remove(p["checkpoint"])
                cfg = _cfg()
                cfg.set("geneva", "search", {k: params[k]
                                             for k in SEARCH_DEFAULTS})
                cfg.save()
            feats = self.features(binary)
            ext = geneva_ext.evolve_argv(feats)
            if params.get("zapret2") and geneva_ext.FEATURE in feats:
                # методы zapret2 — в начальную популяцию; продолжение
                # берёт популяцию из checkpoint, но --ext нужен и ему
                seeds = zapret2_seeds(params)
                ext = ext or geneva_ext.argv(seeds, feats)
                if not resume:
                    p = dict(p, seeds_file=p["seeds"])
                    lib = [str(i.get("strategy", "")).strip()
                           for i in (self._geneva_library(False)
                                     .get("items") or [])]
                    pop = fill_population(
                        seeds, [x for x in lib if "UDP" not in x],
                        int(params["population"]))
                    try:
                        _write_atomic(p["seeds"], "\n".join(pop) + "\n")
                    except OSError as e:
                        return {"ok": False, "error": "методы zapret2 не "
                                "записаны: %s" % e}
            elif params.get("zapret2"):
                log.warning("geneva: методы zapret2 в подборе нужны "
                            "geneva_c 2.0 (ext_xact) — подбор без них",
                            source="geneva")
            args = build_evolve_args(binary, params, p, resume=resume,
                                     ext=ext)
            state = {
                "kind": "evolve", "status": "running", "params": params,
                "started_at": time.time(), "finished_at": None,
                "resumed": bool(resume), "gen": saved.get("gen", -1)
                if resume else -1,
                "best_fitness": saved.get("best_fitness") if resume else None,
                "best": saved.get("best", "") if resume else "",
                "results": [], "exit_code": None,
                "target": search_target(params),
                # Обход, остановленный прошлым прогоном, к этому времени
                # уже возвращён (_finish_job/recover_on_boot): ставим
                # паузу заново.
                "paused_engine": "",
            }
            return self._launch_job(args, state, params)

    def start_eval(self, strategies: list, params: dict = None) -> dict:
        """Проверить список готовых стратегий (``geneva eval -f``)."""
        refusal = _auto_refusal() or self._final_refusal()
        if refusal:
            return refusal
        with self._lock:
            if self.job_running():
                return {"ok": False, "error": "подбор или проверка уже идёт"}
            items = []
            for s in strategies or []:
                try:
                    items.append(check_strategy_text(s))
                except ValueError:
                    continue
            if not items:
                return {"ok": False, "error": "нет стратегий для проверки"}
            items = items[:64]
            try:
                base = _cfg().get("geneva", "search", default={}) or {}
                params = validate_search(params or {}, base)
            except ValueError as e:
                return {"ok": False, "error": str(e)}
            binary, err = self._ready_binary()
            if not binary:
                return {"ok": False, "error": err}
            if params["probe"] == "https" and not shutil.which("curl"):
                return {"ok": False, "error": "для пробы https нужен curl "
                        "(opkg install curl) — или выберите tls"}
            items, bad = self.runnable(items, binary)
            if not items:
                return {"ok": False, "error": "нет стратегий для проверки"
                        + (": " + bad[0][1] if bad else "")}
            for s, why in bad[:3]:
                log.info("geneva: проверка без %s — %s"
                         % (_short(s, 60), why), source="geneva")
            p = paths()
            try:
                _write_atomic(p["candidates"], "\n".join(items) + "\n")
            except OSError as e:
                return {"ok": False, "error": "Список стратегий: %s" % e}
            args = build_eval_args(binary, params, p,
                                   ext=self.ext_args(items, binary))
            state = {"kind": "eval", "status": "running", "params": params,
                     "started_at": time.time(), "finished_at": None,
                     "total": len(items), "results": [], "exit_code": None,
                     "target": search_target(params), "paused_engine": ""}
            res = self._launch_job(args, state, params)
            if bad:
                res["skipped"] = [{"strategy": s, "error": why}
                                  for s, why in bad]
            return res

    def _launch_job(self, args: list, state: dict, params: dict,
                    answer=None) -> dict:
        p = paths()
        paused = ""
        if params.get("pause_bypass", True) and not state.get(
                "paused_engine"):
            try:
                from core.bypass_engine import pause_for_search
                paused = pause_for_search()
            except Exception as e:                  # noqa: BLE001
                log.warning("geneva: обход не приостановлен: %s" % e,
                            source="geneva")
                paused = ""
            if paused == "busy":
                return {"ok": False, "error": "движок nfqws2 занят другой "
                        "операцией (подбор, blockcheck) — дождитесь её"}
            state["paused_engine"] = paused
        trim_file(p["job_events"], 0)
        trim_file(p["job_log"], 0)
        self._job_reader = EventReader(p["job_events"])
        self._job_feed.clear()
        self._job_evals.clear()
        try:
            proc = _spawn(args, p["job_log"], stdin_pipe=answer is not None)
        except OSError as e:
            self._restore_paused(state)
            return {"ok": False, "error": "Запуск geneva: %s" % e}
        self._job_proc = proc
        if self._job_answerer is not None:
            self._job_answerer.stop()
        self._job_answerer = None
        if answer is not None:
            self._job_answerer = ExternalAnswerer(
                proc, p["job_events"], answer,
                workers=params.get("workers", 1),
                poll=_poll_proc).start()
        _write_pid(p["job_pid"], proc.pid)
        state["pid"] = proc.pid
        self._job_state = state
        self._save_search_state(state)
        log.info("geneva: %s запущен (pid %d), цель %s"
                 % ("подбор" if state["kind"] == "evolve" else "проверка",
                    proc.pid, state["target"]), source="geneva")
        self._ensure_monitor()
        return {"ok": True, "pid": proc.pid, "kind": state["kind"],
                "paused_engine": state.get("paused_engine", ""),
                "params": params}

    # ─────── задания режима «Авто» ───────

    def _slot(self, slot: int) -> "AutoJobSlot":
        with self._lock:
            slots = getattr(self, "_auto_slots", None)
            if slots is None:
                slots = self._auto_slots = {}
            if slot not in slots:
                slots[slot] = AutoJobSlot(slot)
            return slots[slot]

    def auto_job_running(self, slot: int = 0) -> bool:
        if slot:
            return self._slot(slot).running()
        with self._lock:
            return self.job_running() and \
                self._job_state.get("owner") == "auto"

    def stop_auto_job(self, slot: int = 0) -> dict:
        """Остановить задачу «Авто» слота (checkpoint сохраняется)."""
        if slot:
            self._slot(slot).stop()
            return {"ok": True}
        if self.auto_job_running():
            return self.stop_search()
        return {"ok": True, "note": "подбор не идёт"}

    def start_auto_job(self, kind: str, params: dict, strategies=None,
                       resume: bool = False, answer=None) -> dict:
        """Запустить ``eval`` или ``evolve`` для сервиса «Авто».

        ``answer(lports)`` → ``(fitness, detail)`` — проба ``external``
        (geneva_c 1.2, ``external_workers``): на каждый ``eval_request``
        отвечает zapret-gui (:class:`ExternalAnswerer`). Без неё —
        команда ``exec`` из ``params["cmd"]``.

        Тот же слот задачи, что у ручного подбора (``_launch_job``): два
        оценщика на одной очереди 311 не уживутся. Обход не ставится на
        паузу — группы «Авто» продолжают работать, у оценщика свои
        локальные порты. Ответ ``busy`` — слот занят (ручной подбор
        на странице): «Авто» подождёт.
        """
        slot = (params or {}).get("slot", 0)
        if isinstance(slot, int) and not isinstance(slot, bool) and \
                0 < slot < AUTO_SLOTS:
            return self._start_slot_job(kind, params, strategies, resume,
                                        answer)
        with self._lock:
            if self.job_running():
                return {"ok": False, "busy": True,
                        "error": "подбор уже идёт"}
            args, state, err = self._prepare_auto_job(
                kind, params, strategies, resume, answer, paths())
            if err:
                return {"ok": False, "error": err}
            return self._launch_job(args, state, state["params"],
                                    answer=answer)

    def _prepare_auto_job(self, kind, params, strategies, resume, answer,
                          p: dict):
        """Общая часть запуска задачи «Авто»: ``(args, state, error)``."""
        params = dict(params or {})
        if answer is not None:
            params["probe"] = "external"
        elif params.get("probe") == "external":
            return None, None, "auto: external без пробы"
        try:
            params = validate_auto_job(params)
        except ValueError as e:
            return None, None, str(e)
        binary, err = self._ready_binary()
        if not binary:
            return None, None, err
        os.makedirs(paths()["auto"], exist_ok=True)
        if kind == "eval":
            items = []
            for x in strategies or []:
                try:
                    items.append(check_strategy_text(x))
                except ValueError:
                    continue
            items, bad = self.runnable(items, binary)
            for s, why in bad[:3]:
                log.info("geneva «Авто»: пропущена %s — %s"
                         % (_short(s, 60), why), source="geneva")
            if not items:
                return None, None, "нет стратегий"
            items = items[:64]
            try:
                _write_atomic(p["auto_candidates"], "\n".join(items) + "\n")
            except OSError as e:
                return None, None, "кандидаты: %s" % e
            args = build_auto_eval_args(
                binary, params, p, ext=self.ext_args(items, binary))
            total = len(items)
        elif kind == "evolve":
            if not params["checkpoint"]:
                return None, None, "auto: checkpoint"
            if resume and not os.path.isfile(params["checkpoint"]):
                resume = False
            if not resume:
                _remove(params["checkpoint"])
            args = build_auto_evolve_args(
                binary, params, p, resume=resume,
                ext=geneva_ext.evolve_argv(self.features(binary)))
            total = 0
        else:
            return None, None, "auto: kind"
        state = {"kind": kind, "owner": "auto", "status": "running",
                 "params": dict(params, pause_bypass=False),
                 "started_at": time.time(), "finished_at": None,
                 "resumed": bool(resume), "gen": -1,
                 "best_fitness": None, "best": "", "results": [],
                 "exit_code": None, "target": params["target"],
                 "total": total, "paused_engine": ""}
        return args, state, ""

    def _start_slot_job(self, kind, params, strategies, resume,
                        answer) -> dict:
        """Задача «Авто» в слоте 1–3: свой процесс, ручной подбор не
        мешает (при «Авто» он отказывает), но идущий ручной подбор
        занимает свои порты 30000+ — тогда ``busy``."""
        slot = self._slot(int(params["slot"]))
        with self._lock:
            manual = self.job_running() and \
                self._job_state.get("owner") != "auto"
        if manual:
            return {"ok": False, "busy": True, "error": "идёт ручной подбор"}
        with slot.lock:
            if slot.running():
                return {"ok": False, "busy": True,
                        "error": "слот подбора занят"}
            args, state, err = self._prepare_auto_job(
                kind, params, strategies, resume, answer, slot.paths())
            if err:
                return {"ok": False, "error": err}
            return slot.launch(args, state, answer=answer,
                               workers=state["params"].get("workers", 1))

    def auto_job_status(self, slot: int = 0) -> dict:
        """Ход и итог последнего задания «Авто» (идущего или законченного)."""
        if slot:
            return self._slot(slot).status()
        with self._lock:
            pid = self._job_pid()
            st = self._job_state
            if st.get("owner") == "auto":
                if pid:
                    self._pump_job()
                elif st.get("status") == "running":
                    rc = _poll_proc(self._job_proc) if self._job_proc else None
                    self._finish_job(rc)
            if self._job_state.get("owner") == "auto":
                st = self._job_state
            else:
                st = self._auto_state or _read_json(paths()["auto_search"])
            out = {
                "running": bool(pid) and st.get("status") == "running",
                "kind": st.get("kind", ""),
                "status": st.get("status", "idle") if st else "idle",
                "key": (st.get("params") or {}).get("key", ""),
                "target": st.get("target", ""),
                "generation": int(st.get("gen", -1)) + 1,
                "generations": int((st.get("params") or {}).get(
                    "generations") or 0),
                "done": int(st.get("done") or 0),
                "total": int(st.get("total") or 0),
                "best": st.get("best", ""),
                "best_fitness": st.get("best_fitness"),
                "results": list(st.get("results") or []),
                "exit_code": st.get("exit_code"),
                "error": st.get("error", ""),
                "started_at": st.get("started_at"),
                "finished_at": st.get("finished_at"),
            }
            if out["running"] and self._job_answerer is not None:
                out.update(self._job_answerer.counters())
            return out

    # ─────── процессы групп «Авто» ───────

    def auto_group_pid(self, queue: int):
        pid = _read_pid(auto_group_paths(queue)["pid"])
        if pid and pid_alive(pid, "run"):
            return pid
        return None

    def auto_groups(self) -> dict:
        """``{очередь: {"pid", "strategy"}}`` живых процессов групп."""
        out = {}
        for q in range(AUTO_QUEUE_BASE, AUTO_QUEUE_BASE + AUTO_QUEUE_MAX):
            pid = self.auto_group_pid(q)
            if not pid:
                continue
            try:
                with open(auto_group_paths(q)["strategy"], "r",
                          encoding="utf-8") as f:
                    strat = f.read().strip()
            except OSError:
                strat = ""
            out[q] = {"pid": pid, "strategy": strat}
        return out

    def auto_apply(self, plan: dict) -> dict:
        """Привести процессы групп к ``plan`` (``{очередь: стратегия}``).

        Живой процесс с той же стратегией не трогается; другая стратегия
        на той же очереди меняется командой ``set_strategy`` (без
        перезапуска), при отказе — перезапуском; упавший поднимается
        заново; очереди не из плана останавливаются. Возвращает
        ``{"ok", "queues": {q: {"pid", "action", "error"}}}``.
        """
        with self._lock:
            out = {}
            ok = True
            binary = ""
            for q in list(self.auto_groups()):
                if q not in plan:
                    self._auto_stop(q)
                    out[q] = {"pid": None, "action": "stopped"}
            for q, strategy in sorted(plan.items()):
                q = int(q)
                if not AUTO_QUEUE_BASE <= q < AUTO_QUEUE_BASE + \
                        AUTO_QUEUE_MAX:
                    out[q] = {"pid": None, "action": "error",
                              "error": "очередь вне %d–%d" % (
                                  AUTO_QUEUE_BASE,
                                  AUTO_QUEUE_BASE + AUTO_QUEUE_MAX - 1)}
                    ok = False
                    continue
                try:
                    strategy = check_strategy_text(strategy)
                except ValueError as e:
                    out[q] = {"pid": None, "action": "error",
                              "error": str(e)}
                    ok = False
                    continue
                gp = auto_group_paths(q)
                pid = self.auto_group_pid(q)
                if pid:
                    cur = self.auto_groups().get(q, {}).get("strategy")
                    if cur == strategy:
                        out[q] = {"pid": pid, "action": "kept"}
                        continue
                # Проверка только для новой стратегии: работающий процесс
                # со своими фейками не снимается из-за минутной недоступности
                # каталога или version --json.
                why = self.ext_problem(strategy)
                if why:
                    # Прежняя стратегия очереди не остаётся вместо новой.
                    self._auto_stop(q)
                    out[q] = {"pid": None, "action": "error", "error": why}
                    ok = False
                    continue
                if pid and not geneva_ext.fits_args(
                        strategy, _read_args(gp["args"])):
                    # без --ext или без нужного фейка: только перезапуск
                    self._auto_stop(q)
                    pid = None
                if pid:
                    try:
                        r = control_request(gp["socket"], "set_strategy",
                                            strategy=strategy)
                    except ControlError as e:
                        r = {"ok": False, "error": str(e)}
                    if r.get("ok"):
                        _write_atomic(gp["strategy"], strategy + "\n")
                        out[q] = {"pid": pid, "action": "switched"}
                        continue
                    self._auto_stop(q)
                if not binary:
                    binary, err = self._ready_binary()
                    if not binary:
                        return {"ok": False, "error": err, "queues": out}
                res = self._auto_spawn(binary, q, strategy)
                out[q] = res
                ok = ok and res.get("action") == "started"
            return {"ok": ok, "queues": out}

    def _auto_spawn(self, binary: str, q: int, strategy: str) -> dict:
        gp = auto_group_paths(q)
        try:
            os.makedirs(gp["dir"], exist_ok=True)
            _write_atomic(gp["strategy"], strategy + "\n")
            trim_file(gp["events"], 0)
            trim_file(gp["log"], 0)
            args = build_auto_run_args(
                binary, q, gp, ext=self.ext_args([strategy], binary))
            _write_atomic(gp["args"], json.dumps(args))
            proc = _spawn(args, gp["log"])
        except OSError as e:
            return {"pid": None, "action": "error",
                    "error": "Запуск geneva: %s" % e}
        _write_pid(gp["pid"], proc.pid)
        self._auto_procs[q] = proc
        ready = _wait_ready_events(proc, gp["events"], timeout=6.0)
        if proc.poll() is not None:
            _remove(gp["pid"])
            tail = " | ".join(tail_lines(gp["log"], 3))
            return {"pid": None, "action": "error",
                    "error": "geneva (очередь %d) завершился при запуске: "
                             "%s%s" % (q, exit_text(proc.returncode),
                                       (" — " + tail) if tail else "")}
        return {"pid": proc.pid, "action": "started", "ready": ready}

    def _auto_stop(self, q: int) -> None:
        gp = auto_group_paths(q)
        pid = _read_pid(gp["pid"])
        if pid and pid_alive(pid, "run"):
            _terminate(pid, "run", wait=5.0)
        proc = self._auto_procs.pop(q, None)
        if proc is not None:
            try:
                proc.wait(timeout=1)
            except Exception:                       # noqa: BLE001
                pass
        _remove(gp["pid"])
        _remove(gp["socket"])

    def auto_stop_all(self) -> None:
        """Остановить все группы «Авто» (правила снимает
        core/geneva_auto_fw)."""
        with self._lock:
            for q in range(AUTO_QUEUE_BASE, AUTO_QUEUE_BASE + AUTO_QUEUE_MAX):
                if _read_pid(auto_group_paths(q)["pid"]) or \
                        q in self._auto_procs:
                    self._auto_stop(q)
            self.auto_host_stop()

    # ─────── «по имени» и детектор ───────

    def auto_host_generation(self) -> int:
        return self._host_gen

    def auto_host_pid(self):
        pid = _read_pid(auto_host_paths()["pid"])
        if pid and pid_alive(pid, "run"):
            return pid
        return None

    def auto_host_apply(self, profiles, exclude_ips=(),
                        exclude_domains=()) -> dict:
        """Процесс «по имени» (geneva_c 2.0) под ``profiles``
        (:func:`core.geneva_auto.host_profiles`). Те же стратегии —
        только новые списки: файлы переписываются и ``reload_lists``;
        другие стратегии — перезапуск (иначе профиль N перечитал бы новый
        список со старой стратегией). Пусто — процесс останавливается.

        ``{"ok", "pid", "action", "udp", "error", "problems"}``."""
        from core import geneva_auto as ga
        from core.geneva_auto_lists import problem as name_problem
        with self._lock:
            binary, err = self._ready_binary()
            if not binary:
                self.auto_host_stop()
                return {"ok": False, "pid": None, "action": "error",
                        "error": err}
            feats = self.features(binary)
            if not all(f in feats for f in ga.HOST_FEATURES):
                self.auto_host_stop()
                return {"ok": True, "pid": None, "action": "unsupported"}
            problems, good = [], []
            names = [n for n, _ in geneva_ext.blob_files()]
            for prof in list(profiles or ())[:ga.MAX_HOST_PROFILES]:
                if prof.get("udp") and "ext_crypto" not in feats:
                    continue        # имя QUIC — из расшифрованного Initial
                try:
                    strat = check_strategy_text(prof["strategy"])
                except ValueError as e:
                    problems.append(str(e))
                    continue
                why = self.ext_problem(strat, binary, names, feats)
                if why:
                    problems.append(why)
                    continue
                doms = []
                for d in prof.get("domains") or ():
                    d = str(d).strip().rstrip(".").lower()
                    if d and "." in d and "/" not in d and \
                            not name_problem(d) and d not in doms:
                        doms.append(d)
                if doms:
                    good.append({"strategy": strat, "udp": bool(
                        prof.get("udp")), "domains": doms,
                        "services": list(prof.get("services") or ())})
            if not good:
                self.auto_host_stop()
                return {"ok": True, "pid": None, "action": "stopped",
                        "problems": problems}
            hp = auto_host_paths()
            udp = any(g["udp"] for g in good)
            # сервисы TCP-профилей, которые процесс правда загрузил
            loaded = sorted({k for g in good if not g["udp"]
                             for k in g["services"]})
            loaded_names = sorted({d for g in good if not g["udp"]
                                   for d in g["domains"]})
            sig = "\n".join(("udp " if g["udp"] else "tcp ") + g["strategy"]
                            for g in good)
            pid = self.auto_host_pid()
            try:
                with open(hp["signature"], "r", encoding="utf-8") as f:
                    reload = bool(pid) and f.read() == sig
            except OSError:
                reload = False
            # Номер очереди мог измениться (он зависит от предела потоков
            # процесса профилей): старый процесс слушал бы другую очередь,
            # а правила ставятся под новую.
            if reload and not _queue_matches(pid, ga.HOST_QUEUE):
                reload = False
            if not reload:
                self.auto_host_stop()
            try:
                os.makedirs(hp["dir"], exist_ok=True)
                # Пустой hostlist взял бы все имена: в каждом есть имя,
                # каждый пишется рядом и переносится — geneva не прочитает
                # половину файла.
                _write_atomic(hp["exclude_ip"],
                              "# адреса групп и «Не трогать»\n" +
                              "\n".join(exclude_ips or ()) + "\n")
                _write_atomic(hp["exclude_hosts"],
                              "# «Не трогать»\n" +
                              "\n".join(exclude_domains or ()) + "\n")
                for i, g in enumerate(good):
                    _write_atomic(os.path.join(hp["dir"], "hosts-%d.txt" % i),
                                  "\n".join(g["domains"]) + "\n")
                    _write_atomic(os.path.join(hp["dir"],
                                               "strategy-%d.txt" % i),
                                  g["strategy"] + "\n")
            except OSError as e:
                self.auto_host_stop()
                return {"ok": False, "pid": None, "action": "error",
                        "error": "файлы «по имени»: %s" % e}
            if reload:
                try:
                    control_request(hp["socket"], "reload_lists")
                except ControlError as e:
                    log.debug("geneva-auto: reload_lists: %s" % e,
                              source="geneva")
                return {"ok": True, "pid": pid, "action": "reloaded",
                        "udp": udp, "problems": problems,
                        "services": loaded, "domains": loaded_names}
            try:
                _write_atomic(hp["profiles"], host_profiles_ini(good, hp))
                strats = [g["strategy"] for g in good]
                ext = geneva_ext.argv(strats, feats) or ["--ext"]
                args = build_host_run_args(binary, hp, udp, ext)
                trim_file(hp["events"], 0)
                trim_file(hp["log"], 0)
                _write_atomic(hp["args"], json.dumps(args))
                proc = _spawn(args, hp["log"])
            except OSError as e:
                return {"ok": False, "pid": None, "action": "error",
                        "error": "Запуск geneva «по имени»: %s" % e}
            _write_pid(hp["pid"], proc.pid)
            self._auto_procs["host"] = proc
            self._host_gen += 1
            _wait_ready_events(proc, hp["events"], timeout=6.0)
            if proc.poll() is not None:
                _remove(hp["pid"])
                tail = " | ".join(tail_lines(hp["log"], 3))
                return {"ok": False, "pid": None, "action": "error",
                        "error": "geneva «по имени» завершился при запуске: "
                                 "%s%s" % (exit_text(proc.returncode),
                                           (" — " + tail) if tail else "")}
            try:
                _write_atomic(hp["signature"], sig)
            except OSError:
                pass
            return {"ok": True, "pid": proc.pid, "action": "started",
                    "udp": udp, "problems": problems, "services": loaded,
                    "domains": loaded_names}

    def auto_host_stop(self) -> None:
        hp = auto_host_paths()
        self._stop_aux(hp["pid"], "host")
        _remove(hp["socket"])
        _remove(hp["signature"])

    def _stop_aux(self, pid_path: str, name: str) -> None:
        pid = _read_pid(pid_path)
        if pid and pid_alive(pid, "run"):
            _terminate(pid, "run", wait=5.0)
        proc = self._auto_procs.pop(name, None)
        if proc is not None:
            try:
                proc.wait(timeout=1)
            except Exception:                       # noqa: BLE001
                pass
        _remove(pid_path)

    def auto_observer_pid(self):
        pid = _read_pid(auto_host_paths()["obs_pid"])
        if pid and pid_alive(pid, "run"):
            return pid
        return None

    def auto_observer_ensure(self) -> dict:
        """Детектор geneva (``ext_auto``) запущен? Упавший — заново
        (его NFLOG-правила geneva снимает сама при выходе).

        Отказ по NFLOG (``nfnetlink_log`` не в ядре) запоминается до
        остановки режима: без подсистемы детектор не поднимется никогда, а
        попытка каждые 15 с — только мусор в журнале и лишний процесс.
        Сбрасывается :meth:`auto_observer_reset` — при включении режима.

        ``{"ok", "pid", "action", "error", "reason"}``; ``reason``:
        ``"no_binary"``, ``"unsupported"``, ``"no_nflog"``, ``"crash"``.
        """
        from core import geneva_auto as ga
        with self._lock:
            pid = self.auto_observer_pid()
            if pid:
                if not _queue_matches(pid, ga.OBSERVE_QUEUE):
                    # Очередь детектора зависит от предела потоков процесса
                    # профилей: старый процесс слушал бы чужой номер.
                    self.auto_observer_stop()
                    pid = None
                else:
                    return {"ok": True, "pid": pid, "action": "kept"}
            if self._obs_disabled:
                # Модуль могли поставить кнопкой, пока детектор был
                # отключён: перепроверяем подсистему на каждом срезе (одно
                # os.path.exists) и, если она появилась, снимаем запрет.
                if self._obs_disabled == "no_nflog" and \
                        nflog_available():
                    self._obs_disabled = ""
                else:
                    return {"ok": True, "pid": None, "action": "disabled",
                            "reason": self._obs_disabled}
            binary, err = self._ready_binary()
            if not binary:
                return {"ok": False, "pid": None, "error": err,
                        "reason": "no_binary"}
            feats = self.features(binary)
        if ga.OBSERVE_FEATURE not in feats or "ext" not in feats:
            return {"ok": True, "pid": None, "action": "unsupported",
                    "reason": "unsupported"}
        # Процесс запускается ВНЕ self._lock: _wait_ready_events ждёт до
        # 6 с, и держать на это время замок менеджера (сокет, статус,
        # подбор) нельзя — срез «Авто» стоит бы всякий перезапуск.
        self._ensure_nflog_module()
        with self._lock:
            hp = auto_host_paths()
            self._stop_aux(hp["obs_pid"], "observe")
            try:
                os.makedirs(os.path.dirname(hp["obs_pid"]), exist_ok=True)
                trim_file(hp["obs_events"], 0)
                trim_file(hp["obs_log"], 0)
                proc = _spawn(build_observe_args(binary, hp), hp["obs_log"])
            except OSError as e:
                return {"ok": False, "pid": None,
                        "error": "Запуск детектора geneva: %s" % e,
                        "reason": "crash"}
            _write_pid(hp["obs_pid"], proc.pid)
            self._auto_procs["observe"] = proc
        _wait_ready_events(proc, hp["obs_events"], timeout=6.0)
        if proc.poll() is not None:
            tail = " | ".join(tail_lines(hp["obs_log"], 3))
            refused = nflog_refused(tail)
            with self._lock:
                _remove(hp["obs_pid"])
                self._auto_procs.pop("observe", None)
                if refused:
                    # Ядро не знает подсистему nfnetlink_log: без модуля
                    # детектор не поднимется никогда. Запоминаем и молчим —
                    # перепроверка при следующем включении режима.
                    self._obs_disabled = "no_nflog"
            if refused:
                return {"ok": True, "pid": None, "action": "disabled",
                        "reason": "no_nflog", "error": tail,
                        "log_tail": tail}
            return {"ok": False, "pid": None,
                    "error": "детектор geneva завершился: %s%s" % (
                        exit_text(proc.returncode),
                        (" — " + tail) if tail else ""),
                    "reason": "crash", "log_tail": tail}
        return {"ok": True, "pid": proc.pid, "action": "started"}

    def _ensure_nflog_module(self) -> None:
        """Один раз за сеанс подгрузить ``nfnetlink_log``, если его нет.

        Ядро пробует автозагрузку по алиасу ``nfnetlink-subsys-4``, но на
        сборках с вычищенным ``modules.dep`` это не срабатывает — и
        детектор падал бы с «Invalid argument», хотя починка — одна
        команда. На OpenWrt модуль просто отсутствует: modprobe ничего не
        найдёт, и дальше работает кнопка установки.
        """
        with self._lock:
            if self._nflog_load_tried:
                return
            self._nflog_load_tried = True
        try:
            from core.kmod_manager import nflog_ensure_module
            nflog_ensure_module()
        except Exception as e:                      # noqa: BLE001
            log.debug("geneva: загрузка модуля NFLOG: %s" % e,
                      source="geneva")

    def auto_observer_reset(self) -> None:
        """Забыть «детектор недоступен» — вызывается при включении режима."""
        with self._lock:
            self._obs_disabled = ""
            self._nflog_load_tried = False

    def auto_observer_status(self) -> dict:
        """``ext_status`` детектора: ``impaired``, ``capacity`` и т.д."""
        if not self.auto_observer_pid():
            return {"ok": False, "error": "детектор не запущен"}
        try:
            return control_request(auto_host_paths()["obs_socket"],
                                   "ext_status")
        except ControlError as e:
            return {"ok": False, "error": str(e)}

    def auto_observer_stop(self) -> None:
        hp = auto_host_paths()
        self._stop_aux(hp["obs_pid"], "observe")
        _remove(hp["obs_socket"])

    # ─────── профили (geneva 2.0): один процесс на все стратегии ───────

    def auto_engine_pid(self):
        pid = _read_pid(auto_engine_paths()["pid"])
        if pid and pid_alive(pid, "run"):
            return pid
        return None

    def auto_engine_status(self) -> dict:
        """``{"pid", "profiles", "workers", "running"}`` процесса
        профилей; профили — из ``profiles.ini`` при запуске."""
        from core import geneva_auto as ga
        ep = auto_engine_paths()
        pid = self.auto_engine_pid()
        args = _read_args(ep["args"])
        workers = 1
        if "--ext-workers" in args:
            try:
                workers = int(args[args.index("--ext-workers") + 1])
            except (IndexError, ValueError):
                workers = 1
        names = []
        try:
            with open(ep["profiles"], "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("[profile "):
                        names.append(line[len("[profile "):].rstrip("]"))
        except OSError:
            pass
        return {"pid": pid, "running": bool(pid), "workers": workers,
                "profiles": names, "queues": [ga.QUEUE_BASE + k
                                              for k in range(workers)]}

    def auto_engine_apply(self, profiles, workers: int) -> dict:  # noqa: C901
        """Запустить (или перезапустить) процесс профилей под ``profiles``
        (:func:`core.geneva_auto.plan_profiles`) и ``workers`` потоков.

        Живой процесс с той же подписью (набор профилей) не трогается:
        новые списки адресов подхватываются перечитыванием файлов, а новые
        стратегии — ``set_strategy`` по каждому профилю (этап 2: когда
        geneva это умеет) или перезапуском.

        ``{"ok", "pid", "action", "workers", "profiles", "error"}``.
        """
        from core import geneva_auto as ga
        ep = auto_engine_paths()
        binary, err = self._ready_binary()
        if not binary:
            self.auto_engine_stop()
            return {"ok": False, "pid": None, "action": "error",
                    "error": err}
        feats = self.features(binary)
        if ga.PROFILE_FEATURE not in feats:
            return {"ok": False, "pid": None, "action": "unsupported",
                    "error": "профили geneva: нужна geneva_c 2.0 с "
                             "ext_profile"}
        profiles = list(profiles or ())
        if not profiles:
            self.auto_engine_stop()
            return {"ok": True, "pid": None, "action": "stopped"}
        strategies = []
        for p in profiles:
            try:
                strategies.append(check_strategy_text(p.strategy))
            except ValueError as e:
                return {"ok": False, "pid": None, "action": "error",
                        "error": str(e)}
        # Пары (имя, путь) для geneva_ext.argv(): он собирает --ext-blob
        # из обоих полей; имена отдельно — для ext_problem().
        blobs = geneva_ext.blob_files()
        names = [n for n, _ in blobs]
        for strat in strategies:
            why = self.ext_problem(strat, binary, names, feats)
            if why:
                return {"ok": False, "pid": None, "action": "error",
                        "error": why}
        # Воркеры в подписи: они дают диапазон очередей, а правила
        # ставятся под него — без перезапуска диапазон не изменится.
        workers = max(1, min(int(workers or 1), ga.ENGINE_WORKERS_MAX))
        # Подпись процесса — набор профилей (имена и порядок) и воркеры:
        # стратегии в неё НЕ входят. С geneva_c X6d (фича
        # ext_profile_runtime) они меняются командой управления, без
        # перезапуска; со старым движком смена стратегии — перезапуск.
        names_of = [getattr(p, "name", "") or ("#%d" % (i + 1))
                    for i, p in enumerate(profiles)]
        sig = "workers %d\n" % workers + "\n".join(names_of)
        strat_of = {}
        ports_of = {}
        for name, p, st in zip(names_of, profiles, strategies):
            strat_of[name] = st
            ports_of[name] = [getattr(p, "tcp_ports", ""),
                              getattr(p, "udp_ports", "")]
        pid = self.auto_engine_pid()
        try:
            with open(ep["signature"], "r", encoding="utf-8") as f:
                same = bool(pid) and f.read() == sig
        except OSError:
            same = False
        runtime = ga.PROFILE_RUNTIME_FEATURE in feats
        old = self._engine_strategies(ep) if same else {}
        old_strat = old.get("profiles", {})
        changed = [n for n in strat_of if old_strat.get(n) != strat_of[n]]
        # Порт-фильтр профиля правило firewall повторяет, а правила стоят
        # до процесса: смена портов при том же имени — только старт.
        port_same = bool(old_strat) and all(
            old.get("ports", {}).get(n) == v for n, v in ports_of.items())
        if same and (not port_same or (changed and not runtime)):
            same = False
        if not same:
            self.auto_engine_stop()
        try:
            os.makedirs(ep["dir"], exist_ok=True)
            for i, p in enumerate(profiles):
                ips = getattr(p, "addresses", None) or []
                if ips:
                    _write_atomic(os.path.join(ep["dir"], "ips-%d.txt" % i),
                                  "# адреса профиля %s\n" % (
                                      getattr(p, "name", "") or i + 1) +
                                  "\n".join(ips) + "\n")
                _write_atomic(os.path.join(ep["dir"],
                                           "strategy-%d.txt" % i),
                              strategies[i] + "\n")
            _write_atomic(ep["profiles"], auto_profiles_ini(profiles, ep))
        except OSError as e:
            return {"ok": False, "pid": None, "action": "error",
                    "error": "файлы профилей: %s" % e}
        reloaded = False
        if same and changed:
            # Стратегии сменились, набор профилей — нет: ``ctl reload``
            # перечитывает файлы (и стратегии, и списки) без разрыва
            # потоков. Движок без X6d этого не умеет — перезапуск.
            reloaded = self._engine_reload(ep)
            if not reloaded:
                self.auto_engine_stop()
                same = False
        if same:
            # Набор профилей тот же, а адреса (CDN) могли смениться:
            # файлы уже переписаны, осталось заставить geneva перечитать
            # списки — перезапуск не нужен.
            if not reloaded:        # reload уже перечитал и списки
                try:
                    control_request(ep["socket"], "reload_lists")
                except ControlError as e:
                    log.debug("geneva-auto: reload_lists (профили): %s" % e,
                              source="geneva")
            self._engine_save_strategies(ep, strat_of, workers, ports_of)
            return {"ok": True, "pid": pid,
                    "action": "updated" if changed else "reloaded",
                    "workers": workers, "profiles": len(profiles)}
        try:
            ext = geneva_ext.argv(strategies, feats, blobs) or ["--ext"]
            args = build_auto_engine_args(binary, ep, workers, ext)
            trim_file(ep["events"], 0)
            trim_file(ep["log"], 0)
            _write_atomic(ep["args"], json.dumps(args))
            proc = _spawn(args, ep["log"])
        except OSError as e:
            return {"ok": False, "pid": None, "action": "error",
                    "error": "Запуск geneva (профили): %s" % e}
        _write_pid(ep["pid"], proc.pid)
        self._auto_procs["engine"] = proc
        ready = _wait_ready_events(proc, ep["events"], timeout=8.0)
        if proc.poll() is not None:
            _remove(ep["pid"])
            tail = " | ".join(tail_lines(ep["log"], 3))
            return {"ok": False, "pid": None, "action": "error",
                    "error": "geneva (профили) завершился при запуске: "
                             "%s%s" % (exit_text(proc.returncode),
                                       (" — " + tail) if tail else "")}
        try:
            _write_atomic(ep["signature"], sig)
        except OSError:
            pass
        self._engine_save_strategies(ep, strat_of, workers, ports_of)
        return {"ok": True, "pid": proc.pid, "action": "started",
                "workers": workers, "profiles": len(profiles),
                "ready": ready}

    def _engine_strategies(self, ep: dict) -> dict:
        """Что сейчас у запущенного процесса профилей.

        ``{"profiles": {имя: стратегия}, "ports": {имя: [tcp, udp]}}``.
        Нужно, чтобы отличить «адреса сменились» (хватит ``reload_lists``)
        от «сменилась стратегия» (``ctl reload`` на движке с X6d) и от
        «сменился порт-фильтр» (только перезапуск: правила firewall стоят
        под старые порты). Пусто — файла нет или он от другого запуска.
        """
        try:
            with open(ep["strategies"], "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return {}
        if not isinstance(data, dict):
            return {}
        profs = data.get("profiles")
        if not isinstance(profs, dict):
            return {}
        ports = data.get("ports")
        if not isinstance(ports, dict):
            ports = {}
        return {"profiles": {str(k): str(v) for k, v in profs.items()},
                "ports": {str(k): list(v) for k, v in ports.items()
                          if isinstance(v, list)}}

    def _engine_save_strategies(self, ep: dict, strat_of: dict,
                                workers: int, ports_of=None) -> None:
        """Запомнить, с чем запущен процесс: стратегии, порты, воркеры."""
        try:
            _write_atomic(ep["strategies"],
                          json.dumps({"workers": workers,
                                      "profiles": strat_of,
                                      "ports": ports_of or {}}, indent=1,
                                     ensure_ascii=False) + "\n")
        except OSError:
            pass

    @staticmethod
    def _engine_reload(ep: dict) -> bool:
        """Перечитать файлы профилей на ходу (X6d: ``ctl reload``).

        ``True`` — движок взял новые стратегии и списки; ``False`` — не
        взял (движок без X6d, файл не сошёлся, мёртвый процесс):
        вызывающий перезапускает. Файлы к этому моменту уже переписаны,
        поэтому одна команда обновляет и стратегии, и адреса.
        """
        try:
            r = control_request(ep["socket"], "reload")
        except ControlError as e:
            log.debug("geneva-auto: reload профилей: %s" % e, source="geneva")
            return False
        if not r.get("ok") and r.get("error"):
            log.debug("geneva-auto: reload профилей: %s" % r.get("error"),
                      source="geneva")
            return False
        return True

    def auto_engine_stats(self) -> dict:
        """``stats`` процесса профилей (сумма по воркерам + по потокам)."""
        if not self.auto_engine_pid():
            return {"ok": False, "error": "процесс профилей не запущен"}
        try:
            return control_request(auto_engine_paths()["socket"], "stats")
        except ControlError as e:
            return {"ok": False, "error": str(e)}

    def auto_engine_flows(self, limit: int = 300) -> dict:
        """Потоки процесса профилей (``ctl ext_flows``): у каждого есть
        ``profile`` — имя профиля, через который он идёт. Дешёвая
        замена счётчикам по стратегиям: ``stats`` у процесса общие."""
        if not self.auto_engine_pid():
            return {"ok": False, "error": "процесс профилей не запущен"}
        try:
            return control_request(auto_engine_paths()["socket"],
                                   "ext_flows", limit=int(limit))
        except ControlError as e:
            return {"ok": False, "error": str(e)}

    def auto_engine_stop(self) -> None:
        ep = auto_engine_paths()
        self._stop_aux(ep["pid"], "engine")
        _remove(ep["socket"])
        _remove(ep["signature"])

    def auto_stats(self, queue: int) -> dict:
        """Счётчики группы через управляющий сокет (``stats``)."""
        if not self.auto_group_pid(queue):
            return {"ok": False, "error": "группа не запущена"}
        try:
            return control_request(auto_group_paths(queue)["socket"],
                                   "stats")
        except ControlError as e:
            return {"ok": False, "error": str(e)}

    def stop_search(self) -> dict:
        """SIGTERM: evolve сохраняет checkpoint и выходит после шага."""
        with self._lock:
            pid = self._job_pid()
            if not pid and self.final_running():
                # итоговая проверка: её конец вернёт обход с паузы
                self._final.cancel()
                self.stop_final_job()
                return {"ok": True, "note": "итоговая проверка остановлена"}
            if not pid:
                return {"ok": True, "note": "подбор не идёт"}
            sub = "evolve" if pid_alive(pid, "evolve") else "eval"
            st = self._job_state or self.search_state()
            # Ставим «остановлен» до сигнала: монитор, увидевший выход,
            # не должен принять его за прерывание.
            st["stop_requested"] = True
            self._job_state = st
            self._save_search_state(st)
        # Ждём выхода (до 30 с) без замка: иначе опрос статуса страницы
        # и MCP висит дольше своего таймаута.
        clean = _terminate(pid, sub, wait=30.0)
        with self._lock:
            # Монитор мог уже дописать итог (или запустили новую задачу):
            # повторный _finish_job превратил бы «остановлен» в «готово».
            if self._job_state is st and st.get("status") == "running":
                self._finish_job(None if clean else -9)
            return {"ok": True, "forced": not clean,
                    "can_resume": self.can_resume()}

    def _pump_job(self) -> None:
        if self._job_reader is None:
            self._job_reader = EventReader(paths()["job_events"])
        st = self._job_state
        changed = False
        total = int((st.get("params") or {}).get("generations") or 0)
        for ev in self._job_reader.read_new():
            kind = ev.get("ev")
            if kind == "eval":
                self._job_evals.append({
                    "strategy": ev.get("strategy", ""),
                    "fitness": ev.get("fitness"),
                    "outcome": ev.get("outcome", ""),
                    "outcome_text": outcome_text(ev.get("outcome")),
                    "detail": str(ev.get("detail") or "")[:200],
                    "verdict": fitness_verdict(ev.get("fitness")),
                })
                if st.get("kind") == "eval":
                    st.setdefault("results", []).append({
                        "strategy": ev.get("strategy", ""),
                        "avg_fitness": ev.get("fitness"),
                        "runs": ev.get("runs", 1),
                        "outcome": ev.get("outcome", "")})
                    st["done"] = len(st["results"])
                    changed = True
                continue
            if kind == "generation":
                st["gen"] = int(ev.get("gen", 0))
                st["best_fitness"] = ev.get("best_fitness")
                st["avg_fitness"] = ev.get("avg_fitness")
                st["best"] = ev.get("best", "")
                changed = True
            elif kind == "baseline":
                st["baseline"] = {"blocked": bool(ev.get("blocked")),
                                  "outcome": ev.get("outcome", ""),
                                  "detail": str(ev.get("detail") or "")[:200]}
                changed = True
            elif kind == "result":
                st["results"] = [
                    {"strategy": b.get("strategy", ""),
                     "avg_fitness": b.get("avg_fitness"),
                     "runs": b.get("runs")}
                    for b in (ev.get("best") or [])][:20]
                changed = True
            elif kind == "exit":
                st["exit_code"] = ev.get("code")
                st["exit_reason"] = ev.get("reason", "")
            d = describe_event(ev, total)
            if d:
                self._job_feed.append({"ts": ev.get("ts"), "level": d[0],
                                       "text": d[1]})
        if changed and st:
            self._save_search_state(st)

    def _finish_job(self, rc) -> None:
        """Процесс задачи вышел: итог в search.json, обход — обратно."""
        p = paths()
        self._pump_job()
        st = self._job_state or self.search_state()
        if not st:
            return
        code = st.get("exit_code")
        if code is None:
            code = rc
        st["exit_code"] = code
        st["finished_at"] = time.time()
        if st.get("stop_requested"):
            st["status"] = "stopped"
        elif code == 0:
            st["status"] = "done"
        elif code == 7:
            st["status"] = "not_blocked"
        elif code == 1:
            # Ни одна стратегия не прошла — прогон закончен честно.
            st["status"] = "done"
        elif code is None or code == -9:
            st["status"] = "interrupted"
        else:
            st["status"] = "error"
            # Код выхода говорит «что», последняя строка лога — «почему»
            # («cannot resolve host», «no NFQUEUE support»…).
            tail = [line for line in tail_lines(p["job_log"], 5)
                    if line.strip()]
            st["error"] = exit_text(code) + (
                " — " + tail[-1].strip()[:300] if tail else "")
        st.pop("stop_requested", None)
        st.pop("pid", None)
        # итоговая проверка лучших найденных: пауза обхода держится до
        # её конца (проверка — в тех же условиях, что подбор)
        try:
            final = self._start_final(st)
        except Exception as e:                      # noqa: BLE001
            log.warning("geneva: итоговая проверка не запустилась: %s" % e,
                        source="geneva")
            st.pop("final", None)
            final = False
        if not final:
            self._restore_paused(st)
        self._save_search_state(st)
        _remove(p["job_pid"])
        self._job_proc = None
        if self._job_answerer is not None:
            self._job_answerer.stop()
            self._job_answerer = None
        if st.get("owner") == "auto":
            # Страница подбора снова показывает ручной поиск.
            self._auto_state = st
            self._job_state = self.search_state()
        log.info("geneva: %s закончен — %s"
                 % ("подбор" if st.get("kind") == "evolve" else "проверка",
                    st["status"]), source="geneva")

    def _restore_paused(self, st: dict) -> None:
        engine = st.get("paused_engine")
        if not engine or st.get("restored"):
            return
        try:
            from core.bypass_engine import resume_after_search
            resume_after_search(engine)
            st["restored"] = True
        except Exception as e:                      # noqa: BLE001
            log.warning("geneva: обход не возвращён после подбора: %s" % e,
                        source="geneva")

    # ─────── итоговая проверка ручного подбора ───────

    def final_running(self) -> bool:
        fc = getattr(self, "_final", None)
        return fc is not None and fc.busy

    def _final_refusal(self) -> dict:
        if not self.final_running():
            return {}
        return {"ok": False, "error_code": "geneva_final",
                "error": "идёт итоговая проверка найденного — подождите "
                         "минуту-две"}

    def _start_final(self, st: dict) -> bool:
        """После ручного ``evolve``: лучшие найденные проверяются на сайте
        и его связанных ресурсах (:mod:`core.geneva_final_check`).
        ``True`` — проверка пошла (пауза обхода снимется по её концу)."""
        from core import geneva_final_check as gfc
        if st.get("owner") == "auto" or st.get("kind") != "evolve" or \
                st.get("status") != "done":
            return False
        try:
            from core.geneva_auto_manager import final_check_enabled
            if not final_check_enabled(_cfg()):
                return False
        except Exception:                           # noqa: BLE001
            return False
        strategies = gfc.pick(st.get("results"))
        if not strategies or self.final_running():
            return False
        binary, _ = self._ready_binary()
        if not binary or "external_workers" not in self.features(binary):
            return False
        host, _, _ = gfc.target_of(st.get("params"))
        if not host:
            return False
        st["final"] = {"status": "running", "strategies": strategies,
                       "items": {}, "started_at": time.time()}
        # адрес и связанные ресурсы — в потоке проверки: DNS и книга
        # «Авто» не под замком менеджера
        fc = gfc.FinalCheck(self, strategies, st.get("params") or {},
                            self._final_done)
        self._final = fc
        log.info("geneva: итоговая проверка %d лучших найденных на %s"
                 % (len(strategies), host), source="geneva")
        fc.start()
        return True

    def _final_done(self, verdicts: dict) -> None:
        """Итог итоговой проверки — в состояние подбора, обход — обратно."""
        with self._lock:
            st = self.search_state()
            fin = dict(st.get("final") or {})
            fin["status"] = "done"
            fin["finished_at"] = time.time()
            fin["items"] = {k: dict(v) for k, v in (verdicts or {}).items()}
            st["final"] = fin
            self._restore_paused(st)
            self._save_search_state(st)
            if self._job_state.get("started_at") == st.get("started_at"):
                self._job_state = st
        try:
            remember_verdicts(fin["items"], st.get("target", ""))
        except OSError as e:
            log.debug("geneva: вердикты проверки: %s" % e, source="geneva")
        good = sum(1 for v in fin["items"].values() if v.get("ok"))
        log.info("geneva: итоговая проверка: открылось с %d из %d"
                 % (good, len(fin["items"])), source="geneva")

    def start_final_job(self, strategies, probe) -> dict:
        """``geneva eval --probe external`` итоговой проверки в слоте
        :data:`core.geneva_final_check.SLOT`; ``probe(lports, strategy)``."""
        from core import geneva_final_check as gfc
        slot = self._slot(gfc.SLOT)
        params = {"probe": "external", "target": "final", "workers": 1,
                  "slot": gfc.SLOT, "timeout": 60}
        with slot.lock:
            if slot.running():
                return {"ok": False, "error": "слот оценщика занят"}
            args, state, err = self._prepare_auto_job(
                "eval", params, strategies, False, probe, slot.paths())
            if err:
                return {"ok": False, "error": err}
            state["owner"] = "final"
            return slot.launch(args, state, answer=probe, workers=1,
                               with_strategy=True)

    def final_job_status(self) -> dict:
        from core import geneva_final_check as gfc
        return self._slot(gfc.SLOT).status()

    def stop_final_job(self) -> None:
        from core import geneva_final_check as gfc
        self._slot(gfc.SLOT).stop()

    def search_status(self) -> dict:
        """Прогресс поиска для страницы и MCP."""
        with self._lock:
            pid = self._job_pid()
            if not self._job_state:
                self._job_state = self.search_state()
            if pid:
                self._pump_job()
            elif self._job_state.get("status") == "running":
                # GUI перезапускали, а процесс за это время закончил (или
                # роутер перезагрузили): итог дочитываем из событий.
                self._finish_job(None)
            st = dict(self._job_state)
            params = st.get("params") or {}
            gens = int(params.get("generations") or 0)
            gen_done = int(st.get("gen", -1)) + 1
            out = {
                "running": bool(pid),
                "owner": st.get("owner", "manual") if st else "manual",
                "kind": st.get("kind", ""),
                "status": st.get("status", "idle") if st else "idle",
                "params": params,
                "target": st.get("target", ""),
                "started_at": st.get("started_at"),
                "finished_at": st.get("finished_at"),
                "generation": gen_done,
                "generations": gens,
                "percent": int(100 * gen_done / gens) if gens and
                st.get("kind") == "evolve" else (
                    int(100 * int(st.get("done") or 0) /
                        max(1, int(st.get("total") or 1)))
                    if st.get("kind") == "eval" else 0),
                "best_fitness": st.get("best_fitness"),
                "best": st.get("best", ""),
                "baseline": st.get("baseline"),
                "results": st.get("results") or [],
                "final": st.get("final"),
                "exit_code": st.get("exit_code"),
                "exit_text": exit_text(st["exit_code"])
                if st.get("exit_code") is not None else "",
                "error": st.get("error", ""),
                "paused_engine": st.get("paused_engine", ""),
                "can_resume": self.can_resume() and not pid,
                "can_extend": self.can_extend() and not pid,
                "events": list(self._job_feed)[-40:],
                "evals": list(self._job_evals),
            }
            if st.get("kind") == "eval":
                out["done"] = int(st.get("done") or 0)
                out["total"] = int(st.get("total") or 0)
            return out

    def forget_search(self) -> dict:
        """Забыть сохранённый поиск (checkpoint и search.json)."""
        with self._lock:
            if self.job_running():
                return {"ok": False, "error": "сначала остановите подбор"}
            p = paths()
            for key in ("checkpoint", "search", "candidates"):
                _remove(p[key])
            self._job_state = {}
            self._job_feed.clear()
            self._job_evals.clear()
            return {"ok": True}

    # ─────── фоновый присмотр ───────

    def _ensure_monitor(self) -> None:
        if self._monitor and self._monitor.is_alive():
            return
        self._monitor_stop.clear()
        self._monitor = threading.Thread(target=self._monitor_loop,
                                         daemon=True, name="geneva-monitor")
        self._monitor.start()

    def _monitor_loop(self) -> None:
        """Пока что-то работает: события, конец задачи, правила firewall."""
        while not self._monitor_stop.wait(2.0):
            try:
                with self._lock:
                    job_pid = self._job_pid()
                    if job_pid:
                        self._pump_job()
                    elif self._job_state.get("status") == "running":
                        rc = _poll_proc(self._job_proc) if self._job_proc else None
                        self._finish_job(rc)
                    run_pid = self._run_pid()
                    if run_pid:
                        self._pump_run()
                        self._check_firewall()
                    if not job_pid and not run_pid:
                        return
            except Exception as e:                  # noqa: BLE001
                log.debug("geneva monitor: %s" % e, source="geneva")

    def _check_firewall(self) -> None:
        """Keenetic и fw3/fw4 сносят чужие правила — тогда перезапуск.

        Раз в 30 с: правила geneva видны по таблице ``inet geneva_<q>``
        (nft) или переходу в цепочку ``GENEVA_<q>_OUT`` (iptables).
        Перезапуск — то же, что делает хук ``010-geneva.sh`` апстрима.
        """
        now = time.time()
        if now - self._fw_checked < 30:
            return
        self._fw_checked = now
        present = rules_present(int(run_settings().get("queue") or RUN_QUEUE))
        if present:
            self._fw_seen = True
            return
        if present is None or not self._fw_seen:
            return
        log.warning("geneva: правила перехвата пропали (пересборка "
                    "firewall системой) — перезапускаю движок",
                    source="geneva")
        self.stop()
        self.start()

    def recover_on_boot(self) -> None:
        """Старт GUI: подхватить живые процессы и дописать итог поиска."""
        with self._lock:
            st = self.search_state()
            if st:
                self._job_state = st
            auto = _read_json(paths()["auto_search"])
            if auto.get("status") == "running" and self.job_running():
                # Идёт задание «Авто»: события — в его состояние.
                self._job_state = auto
                st = {}
            if self.job_running() or self.is_running():
                self._ensure_monitor()
            elif st.get("status") == "running":
                self._finish_job(None)
            elif st.get("paused_engine") and not st.get("restored"):
                self._restore_paused(st)
                self._save_search_state(st)
            if (st.get("final") or {}).get("status") == "running":
                # GUI перезапускали посреди итоговой проверки
                st["final"]["status"] = "interrupted"
                self._restore_paused(st)
                self._save_search_state(st)
            if auto.get("status") == "running" and not self.job_running():
                # Питание пропало посреди подбора «Авто»: дописать итог.
                auto["status"] = "interrupted"
                auto["finished_at"] = time.time()
                self._save_search_state(auto)
                self._auto_state = auto


FINAL_VERDICTS_MAX = 200


def final_verdicts_path() -> str:
    return os.path.join(state_dir(), "final.json")


def final_verdicts() -> dict:
    """Вердикты итоговой проверки: ``{стратегия: {ok, detail, at,
    target}}``."""
    d = _read_json(final_verdicts_path())
    return d if isinstance(d, dict) else {}


def remember_verdicts(items: dict, target: str = "") -> None:
    """Вердикты итоговой проверки — к «Найденным» (последние
    :data:`FINAL_VERDICTS_MAX`)."""
    if not items:
        return
    d = final_verdicts()
    now = time.time()
    for strat, v in items.items():
        d[strat] = {"ok": v.get("ok"), "detail": str(v.get("detail")
                                                     or "")[:300],
                    "at": now, "target": target}
    keep = sorted(d.items(), key=lambda kv: -float(kv[1].get("at") or 0))
    _write_atomic(final_verdicts_path(), json.dumps(
        dict(keep[:FINAL_VERDICTS_MAX]), ensure_ascii=False))


def auto_slot_paths(slot: int) -> dict:
    """Файлы задачи слота 1–3 «Авто»: события и лог в ОЗУ, кандидаты —
    рядом с кандидатами слота 0."""
    rt = os.path.join(runtime_dir(), "auto")
    st = os.path.join(state_dir(), "auto")
    k = int(slot)
    return {"auto_candidates": os.path.join(st, "candidates-%d.txt" % k),
            "job_events": os.path.join(rt, "job-%d.jsonl" % k),
            "job_log": os.path.join(rt, "job-%d.log" % k),
            "job_pid": os.path.join(rt, "job-%d.pid" % k),
            "db": paths()["db"]}


def job_event(st: dict, ev: dict) -> bool:
    """Событие задачи ``eval``/``evolve`` в её состояние (итоги, поколения,
    код выхода); ``True`` — состояние изменилось."""
    kind = ev.get("ev")
    if kind == "eval":
        if st.get("kind") != "eval":
            return False
        st.setdefault("results", []).append({
            "strategy": ev.get("strategy", ""),
            "avg_fitness": ev.get("fitness"),
            "runs": ev.get("runs", 1),
            "outcome": ev.get("outcome", "")})
        st["done"] = len(st["results"])
        return True
    if kind == "generation":
        st["gen"] = int(ev.get("gen", 0))
        st["best_fitness"] = ev.get("best_fitness")
        st["best"] = ev.get("best", "")
        return True
    if kind == "result":
        st["results"] = [
            {"strategy": b.get("strategy", ""),
             "avg_fitness": b.get("avg_fitness"), "runs": b.get("runs")}
            for b in (ev.get("best") or [])][:20]
        return True
    if kind == "exit":
        st["exit_code"] = ev.get("code")
        return True
    return False


def job_status_view(st: dict, running: bool, answerer=None) -> dict:
    """Состояние задачи «Авто» → ответ ``auto_job_status``; ``answerer``
    (:class:`ExternalAnswerer`) — сколько проверяется сейчас."""
    st = st or {}
    out = {
        "running": running and st.get("status") == "running",
        "kind": st.get("kind", ""),
        "status": st.get("status", "idle") if st else "idle",
        "key": (st.get("params") or {}).get("key", ""),
        "target": st.get("target", ""),
        "generation": int(st.get("gen", -1)) + 1,
        "generations": int((st.get("params") or {}).get(
            "generations") or 0),
        "done": int(st.get("done") or 0),
        "total": int(st.get("total") or 0),
        "best": st.get("best", ""),
        "best_fitness": st.get("best_fitness"),
        "results": list(st.get("results") or []),
        "exit_code": st.get("exit_code"),
        "error": st.get("error", ""),
        "started_at": st.get("started_at"),
        "finished_at": st.get("finished_at"),
    }
    if answerer is not None:
        out.update(answerer.counters())
    if not out["running"]:
        out["probing"] = 0
    return out


def finish_status(st: dict, code) -> None:
    """Код выхода задачи → ``status`` (как у ручного подбора)."""
    if st.get("stop_requested"):
        st["status"] = "stopped"
    elif code in (0, 1):
        st["status"] = "done"
    elif code == 7:
        st["status"] = "not_blocked"
    elif code is None or code == -9:
        st["status"] = "interrupted"
    else:
        st["status"] = "error"


class AutoJobSlot:
    """Задача «Авто» в слоте 1–3: свой процесс ``eval``/``evolve`` со своей
    очередью и блоком портов (подборы рядом, ``split_workers``). Слот 0 —
    общая с ручным подбором задача менеджера. Состояние только в памяти:
    после перезапуска GUI подбор «Авто» начинается заново (с checkpoint)."""

    def __init__(self, slot: int):
        self.slot = int(slot)
        self.proc = None
        self.answerer = None
        self.reader = None
        self.state = {}
        self.lock = threading.Lock()

    def paths(self) -> dict:
        return auto_slot_paths(self.slot)

    def running(self) -> bool:
        return self.proc is not None and _poll_proc(self.proc) is None

    def launch(self, args: list, state: dict, answer=None,
               workers: int = 1, with_strategy: bool = False) -> dict:
        p = self.paths()
        os.makedirs(os.path.dirname(p["job_events"]), exist_ok=True)
        trim_file(p["job_events"], 0)
        trim_file(p["job_log"], 0)
        self.reader = EventReader(p["job_events"])
        try:
            proc = _spawn(args, p["job_log"],
                          stdin_pipe=answer is not None)
        except OSError as e:
            return {"ok": False, "error": "Запуск geneva: %s" % e}
        self.proc = proc
        if self.answerer is not None:
            self.answerer.stop()
        self.answerer = ExternalAnswerer(
            proc, p["job_events"], answer, workers=workers,
            with_strategy=with_strategy, poll=_poll_proc).start() \
            if answer is not None else None
        _write_pid(p["job_pid"], proc.pid)
        state["pid"] = proc.pid
        self.state = state
        log.info("geneva: слот %d «Авто»: %s запущен (pid %d), цель %s"
                 % (self.slot, "подбор" if state["kind"] == "evolve"
                    else "проверка", proc.pid, state["target"]),
                 source="geneva")
        return {"ok": True, "pid": proc.pid, "kind": state["kind"]}

    def pump(self) -> None:
        if self.reader is None:
            return
        for ev in self.reader.read_new():
            job_event(self.state, ev)

    def finish(self) -> None:
        self.pump()
        st = self.state
        if not st or st.get("status") != "running":
            return
        rc = _poll_proc(self.proc) if self.proc else None
        code = st.get("exit_code")
        if code is None:
            code = rc
        st["exit_code"] = code
        st["finished_at"] = time.time()
        finish_status(st, code)
        if st["status"] == "error":
            tail = [line for line in tail_lines(self.paths()["job_log"], 5)
                    if line.strip()]
            st["error"] = exit_text(code) + (
                " — " + tail[-1].strip()[:300] if tail else "")
        st.pop("stop_requested", None)
        _remove(self.paths()["job_pid"])
        self.proc = None
        if self.answerer is not None:
            self.answerer.stop()
            self.answerer = None

    def status(self) -> dict:
        with self.lock:
            if self.running():
                self.pump()
            elif self.state.get("status") == "running":
                self.finish()
            return job_status_view(self.state, self.running(),
                                   self.answerer)

    def stop(self, wait: float = 30.0) -> None:
        with self.lock:
            if not self.running():
                return
            self.state["stop_requested"] = True
            pid = self.proc.pid
        sub = "evolve" if self.state.get("kind") == "evolve" else "eval"
        _terminate(pid, sub, wait=wait)
        with self.lock:
            self.finish()


def stop_slot_leftovers() -> None:
    """Процессы слотов 1–3 от прошлого запуска GUI (по pid-файлам)."""
    for k in range(1, AUTO_SLOTS):
        path = auto_slot_paths(k)["job_pid"]
        pid = _read_pid(path)
        if pid:
            for sub in ("evolve", "eval"):
                if pid_alive(pid, sub):
                    _terminate(pid, sub, wait=5.0)
                    break
        _remove(path)


def summarize_stats(stats: dict) -> dict:
    """Счётчики ``stats`` → карточка: что видно человеку сразу."""
    keys = ("uptime_ms", "paused", "pkts_out", "pkts_in", "triggered",
            "accepted", "modified", "dropped", "injected", "delayed",
            "pending", "send_errors", "verdict_errors", "parse_errors",
            "overruns")
    out = {k: stats.get(k) for k in keys if k in stats}
    errors = sum(int(stats.get(k) or 0) for k in (
        "send_errors", "verdict_errors", "parse_errors", "overruns"))
    out["errors"] = errors
    trees = []
    for direction in ("out_trees", "in_trees"):
        for t in stats.get(direction) or []:
            if isinstance(t, dict):
                trees.append({"dir": "out" if direction == "out_trees"
                              else "in", "tree": t.get("tree", ""),
                              "fired": int(t.get("fired") or 0)})
    out["trees"] = trees
    pkts = int(stats.get("pkts_out") or 0) + int(stats.get("pkts_in") or 0)
    if not pkts:
        out["verdict"] = "no_traffic"
    elif not int(stats.get("triggered") or 0):
        out["verdict"] = "not_firing"
    else:
        out["verdict"] = "working"
    return out


def parse_db_lines(text: str) -> list:
    """Вывод ``geneva db top --json`` (JSONL) → строки для таблицы."""
    items = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict) or not row.get("s"):
            continue
        runs = int(row.get("runs") or 0)
        ok = int(row.get("ok") or 0)
        items.append({
            "strategy": row["s"],
            "target": row.get("t", ""),
            "runs": runs,
            "ok": ok,
            "success_rate": round(ok / runs, 3) if runs else 0.0,
            "avg_fitness": round(float(row.get("fit_sum") or 0) / runs, 1)
            if runs else 0.0,
            "best_fitness": row.get("fit_best"),
            "last_ok": row.get("last_ok"),
        })
    return items


def rules_present(queue: int):
    """Стоят ли правила geneva: True / False / None (не проверить)."""
    if shutil.which("nft"):
        try:
            r = subprocess.run(["nft", "list", "table", "inet",
                                "geneva_%d" % queue], capture_output=True,
                               timeout=5, stdin=subprocess.DEVNULL)
            if r.returncode == 0:
                return True
        except (OSError, subprocess.SubprocessError):
            pass
    if shutil.which("iptables"):
        try:
            r = subprocess.run(["iptables", "-t", "mangle", "-C",
                                "POSTROUTING", "-j",
                                "GENEVA_%d_OUT" % queue],
                               capture_output=True, timeout=5,
                               stdin=subprocess.DEVNULL)
            return r.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return None
    return None if not shutil.which("nft") else False


_instance = None
_instance_lock = threading.Lock()


def get_geneva_manager() -> GenevaManager:
    global _instance
    if _instance is None:
        with _instance_lock:
            if _instance is None:
                _instance = GenevaManager()
    return _instance

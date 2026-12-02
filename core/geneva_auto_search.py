# core/geneva_auto_search.py
"""
Режим «Авто» geneva: подбор и проверка стратегий для одного сервиса.

Перенос подбора ``GenevaAuto`` из AutoTuner, переделанный под скорость на
роутере. Сервис один за раз (очередь выбирает книга,
:meth:`core.geneva_auto.Book.next_to_search`), работа — в своём потоке,
менеджер режима только забирает итог (:meth:`AutoSearch.result`).

Сервис с пробой (сайт, DNS, повторяемый протокол):

1. **быстрые кандидаты** — до 12 стратегий (стратегии работающих групп,
   найденные раньше для этой цели в базе оценок ``db_top``, шаблоны
   ``AUTO_CANDIDATES_*``) одним ``geneva eval`` с ``--workers N``:
   кандидаты оцениваются **параллельно**, каждый воркер со своего блока
   локальных портов. Отличие от эталона: там кандидаты шли по одному
   через применение группы (кандидат × (применение + 1 с + проба)), здесь
   все разом за одну-две пробы по времени, а применением проверяется
   только прошедший;
2. если никто не прошёл — **``geneva evolve``** (популяция 20, 10
   поколений, ``--protos`` по транспорту, тоже с ``--workers N``). Свой
   checkpoint на сервис: следующий подбор продолжает его ``--resume`` с
   +5 поколений. База оценок общая, цель — ``https:<host>`` или
   ``replay:<ip>:<port>``: найденное засевает следующий поиск;
3. **проверка на трафике сервиса**: лучшие (до 3) прошедшие стратегии по
   очереди применяются к сервису пробной группой (``trial``, п. 5 —
   ``geneva run`` на адреса сервиса), через 1 с — проба с обходом. Первая
   рабочая — итог ``applied``.

Обе задачи geneva делают ту же пробу, что подтверждение
(:mod:`core.geneva_auto_probes`), с порта воркера. С geneva_c 1.2 (фича
``external_workers`` в ``geneva version --json``) — пробой ``external``:
geneva пишет ``eval_request`` с блоком портов воркера, zapret-gui
пробует в своём процессе и отвечает фитнесом по ``id``, все воркеры
разом. Python не запускается на каждую оценку (на роутере это секунды
на старт интерпретатора), а фитнес точный: «нет ответа» (−400) и «поток
сломан» (−480) geneva различает. Без фичи — пробой ``exec``: команда
:mod:`core.geneva_auto_probe_cli` с той же пробой, шкала грубее.

Сервис без пробы (WireGuard, DHT, ICE/Discord): кандидаты по одному
применяются пробной группой, успех — успешный поток самого клиента
(наблюдение) за 50 с. Подбор ``evolve`` для них невозможен: оценивать
нечем.

Ручной подбор на странице занимает тот же слот задачи geneva: тогда итог
``busy``, менеджер вернёт сервис в ``blocked`` и попробует позже.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import sys
import threading
import time
from dataclasses import dataclass, field

from core import geneva_auto as ga
from core import geneva_ext
from core.log_buffer import log

TRIAL_SETTLE = 1.0            # после применения пробной группы
TRIAL_PASSES = 2              # проверок с обходом подряд (AutoRules.TrialPasses)
UNPROBED_WAIT = 50.0          # сервис без пробы: успешный поток клиента
VERIFY_TOP = 3                # сколько прошедших проверять на трафике
BY_TRAFFIC_EXTRA = 12         # без пробы: столько непроверенных после проверенных
JOB_POLL = 2.0
DB_PROVEN_FILES = 8            # баз целей «Авто» в «проверенные в сети»
EVAL_BATCH = 64               # стратегий на один eval (как в _prepare_auto_job)
EXEC_TIMEOUT_WEB = 16         # страница — 12 с, с запасом на запуск python
EXEC_TIMEOUT_REPLAY = 10
DEFAULT_WORKERS = 4
EXTERNAL_FEATURE = "external_workers"   # geneva_c 1.2: external и N воркеров
MAX_WORKERS = 32           # предел geneva_c (EVAL_MAX_WORKERS)
# Имя хоста уходит в команду ``sh -c`` (в кавычках shlex) — и всё равно
# только такое: оно пришло из DNS-ответа или SNI, то есть от чужих.
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

# Итоги подбора.
APPLIED = "applied"
NOT_FOUND = "not_found"
NOT_BLOCKED = "not_blocked"   # evolve: без стратегии открылось (код 7)
BUSY = "busy"                 # слот geneva занят ручным подбором
CANCELLED = "cancelled"
ERROR = "error"


@dataclass
class SearchResult:
    key: str
    outcome: str
    strategy: str = ""
    fitness: float = 0.0
    detail: str = ""
    tried: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"key": self.key, "outcome": self.outcome,
                "strategy": self.strategy, "fitness": self.fitness,
                "detail": self.detail, "tried": list(self.tried)}


# ───────────────────────────── чистые функции ───────────────────────

def slug(key: str) -> str:
    """Имя файла сервиса: ключ содержит «:» и адреса IPv6."""
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]


def probe_script() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "geneva_auto_probe_cli.py")


def probe_spec(s: ga.Service):
    """Что пробовать у сервиса (:func:`core.geneva_auto_probe_cli.measure`)
    или ``None`` — пробы нет. Адрес — новейший адрес сервиса."""
    from core import geneva_auto_probes as pr
    if not s.address:
        return None
    spec = {"ip": s.address, "port": s.port}
    if s.kind == ga.WEB:
        host = s.host or s.name
        if not _HOST_RE.match(host or ""):
            return None
        spec.update(kind="web", host=host, tls=s.port != 80)
        if s.criteria:
            spec["criteria"] = dict(s.criteria)
        if host in pr._national_hosts:
            # корень Минцифры: процесс пробы exec этой памяти не видит
            spec["name_only"] = True
        return spec
    plan = pr.replay_plan(s)
    if plan is None:
        return None
    payloads, udp, fresh = plan
    spec.update(kind="replay", udp=bool(udp), fresh=fresh or "",
                payloads=[] if fresh else list(payloads))
    return spec


def probe_argv(s: ga.Service, *, python: str, script: str,
               replay_file: str = ""):
    """argv пробы ``exec`` для сервиса или ``None`` — пробы нет.

    ``{lports}`` подставит geneva. Адреса — новейший адрес сервиса.
    """
    spec = probe_spec(s)
    if spec is None:
        return None
    argv = [python, script, "--ip", spec["ip"], "--port", str(spec["port"]),
            "--lports", "{lports}"]
    if spec["kind"] == "web":
        argv += ["--kind", "web", "--host", spec["host"],
                 "--tls", "1" if spec["tls"] else "0"]
        crit = spec.get("criteria") or {}
        for k in ("min_rate", "pad", "min_bytes"):
            if crit.get(k):
                argv += ["--" + k.replace("_", "-"), str(int(crit[k]))]
        if spec.get("name_only"):
            argv.append("--name-only")
        return argv
    argv += ["--kind", "replay"]
    if spec["udp"]:
        argv.append("--udp")
    if spec["fresh"]:
        argv += ["--fresh", spec["fresh"]]
    elif spec["payloads"]:
        if not replay_file:
            return None
        argv += ["--replay-file", replay_file]
    return argv


def external_probe(spec: dict, measure=None):
    """Проба для ``--probe external``: ``lports`` (``"30000-30063"``) →
    ``(fitness, detail)``. Та же, что у скрипта ``exec``, но в процессе
    zapret-gui и с точным фитнесом: «нет ответа» (−400) и «сломан
    поток» (−480) geneva теперь различает."""
    if measure is None:
        from core.geneva_auto_probe_cli import measure
    from core.geneva_auto_probe_cli import parse_lports

    def probe(lports: str):
        fit, outcome, detail = measure(spec, parse_lports(lports))
        return fit, ("%s: %s" % (outcome, detail))[:200]
    return probe


def command_text(argv) -> str:
    """argv → строка для ``sh -c``; ``{lports}`` geneva подставит внутри
    кавычек, это всё равно одно слово."""
    return " ".join(shlex.quote(a) for a in argv)


def db_path(auto_dir: str, s: ga.Service) -> str:
    """База оценок цели подбора «Авто» (своя у каждой цели: geneva
    сжимает базу перезаписью, и два подбора рядом один файл не делят)."""
    return os.path.join(auto_dir, "db", slug(ga.search_target(s)) + ".jsonl")


def seed_db(shared: str, path: str) -> None:
    """Первый подбор цели: её база начинается с общей (там оценки прежних
    версий и ручного подбора — geneva засевает ими популяцию)."""
    try:
        # каталог нужен всегда: без общей базы geneva создаст файл цели
        # сама, но в несуществующем каталоге — exit 5
        os.makedirs(os.path.dirname(path), exist_ok=True)
    except OSError as e:
        log.debug("geneva-auto: каталог баз не создан: %s" % e,
                  source="geneva")
    if os.path.isfile(path) or not os.path.isfile(shared):
        return
    try:
        tmp = path + ".tmp"
        shutil.copyfile(shared, tmp)
        os.replace(tmp, path)
    except OSError as e:
        log.debug("geneva-auto: база цели не скопирована: %s" % e,
                  source="geneva")


def job_params(s: ga.Service, *, cmd: str, workers: int,
               checkpoint: str = "", generations: int = ga.GENERATIONS,
               key: str = "", probe: str = "exec", slot: int = 0,
               split: bool = False, db: str = "") -> dict:
    return {
        "slot": int(slot),
        "split": bool(split),
        "db": db,
        "probe": probe,
        "cmd": cmd,
        "target": ga.search_target(s),
        "protos": ga.protos_for(s),
        "population": ga.POPULATION,
        "generations": generations,
        "workers": max(1, min(int(workers or 1), MAX_WORKERS)),
        "timeout": EXEC_TIMEOUT_WEB if s.kind == ga.WEB
        else EXEC_TIMEOUT_REPLAY,
        "checkpoint": checkpoint,
        "key": key or s.key,
    }


def passing(results, limit: int = VERIFY_TOP, skip=()) -> list:
    """Прошедшие (fitness > 0) стратегии, лучшие первыми:
    ``[(strategy, fitness)]``. geneva вычитает штрафы из +400, поэтому
    порог — ноль, а не 400."""
    best = {}
    for r in results or []:
        strat = str(r.get("strategy") or "").strip()
        try:
            fit = float(r.get("avg_fitness", r.get("fitness")))
        except (TypeError, ValueError):
            continue
        if not strat or fit <= 0 or strat in skip:
            continue
        if fit > best.get(strat, float("-inf")):
            best[strat] = fit
    out = sorted(best.items(), key=lambda kv: -kv[1])
    return out[:limit]


def next_generations(memo: dict, checkpoint_exists: bool,
                     first: int = None, more: int = None):
    """``(generations, resume)``: продолжение — ``+more`` поколений к
    прошлым, первый запуск — ``first`` (важные сервисы приходят с
    большей глубиной, см. :func:`core.geneva_auto.evolve_depth`)."""
    first = ga.GENERATIONS if first is None else first
    more = ga.MORE_GENERATIONS if more is None else more
    done = int((memo or {}).get("generations") or 0)
    if checkpoint_exists and done > 0:
        return min(200, done + more), True
    return first, False


# ───────────────────────────── подбор ───────────────────────────────

class AutoSearch:
    """Подбор одного сервиса в своём потоке.

    Зависимости подменяются в тестах:

    * ``geneva`` — :class:`core.geneva_manager.GenevaManager`
      (``start_auto_job``, ``auto_job_status``, ``stop_search``,
      ``db_top``);
    * ``probes`` — :class:`core.geneva_auto_probes.AutoProbes`;
    * ``trial(service, strategy)`` — применить пробную группу (``None``
      — снять); ``False`` — не применилась. Нет функции — проверка на
      трафике пропускается, прошедшая оценку стратегия принимается;
    * ``ok_since(key, t)`` — был ли с момента ``t`` успешный поток
      клиента этого сервиса (наблюдение);
    * ``related(service, strategy)`` — итоговая проверка связанных
      ресурсов (AutoTuner 1.5): пробная стратегия по имени и на семейство
      сайта (:func:`core.geneva_related.trial_families`), ответ —
      ``{"pid", "hosts": [(имя, адрес)], "exclude": NameList}`` или
      ``None`` (процесса «по
      имени» нет); ``related(service, None)`` снимает это и отвечает
      ``{"pid"}`` процесса до снятия.
    """

    def __init__(self, *, geneva=None, probes=None, trial=None,
                 ok_since=None, workers=DEFAULT_WORKERS,
                 python: str = sys.executable, script: str = "",
                 clock=time.time, paths=None, external=None,
                 measure=None, slot: int = 0, ext=None, related=None):
        self._geneva = geneva
        # Слот задачи geneva (0 — общий с ручным подбором) и деление
        # потоков (подборы рядом: свой блок портов у каждого).
        self.slot = int(slot)
        self.split = False
        self._probes = probes
        self._trial = trial
        self._ok_since = ok_since
        self._related = related
        # итоговая проверка связанных ресурсов (geneva.final_check)
        self.final_check = True
        self.workers = workers
        self._python = python
        self._script = script or probe_script()
        self._clock = clock
        self._paths = paths
        # ``None`` — по фиче установленного geneva; ``measure`` — проба
        # для external (тесты подменяют)
        self._use_external = external
        self._measure = measure
        # ``(ext, фейки)`` для методов zapret2; ``None`` — по geneva
        self._use_ext = ext
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._result = None
        self._progress = {}

    # ── зависимости по умолчанию ──

    def _gm(self):
        if self._geneva is None:
            from core.geneva_manager import get_geneva_manager
            self._geneva = get_geneva_manager()
        return self._geneva

    def _pr(self):
        if self._probes is None:
            from core.geneva_auto_probes import get_auto_probes
            self._probes = get_auto_probes()
        return self._probes

    def _p(self) -> dict:
        if self._paths is None:
            from core.geneva_manager import paths
            return paths()
        return self._paths

    # ── снаружи ──

    @property
    def busy(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def start(self, s: ga.Service, running=(), proven=(),
              only: str = "", first=()) -> bool:
        """Начать подбор ``s`` фоном. ``False`` — уже идёт другой.

        ``proven`` — стратегии, работающие в этой сети для других
        сервисов, и импортированные, уже по рангу (их пробуют первыми).
        ``first`` — пробовать раньше всех (стратегия семейства).
        ``only`` — стратегия пользователя: только проверка на трафике
        сервиса, без перебора и генетического подбора."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            self._stop = threading.Event()
            self._result = None
            snap = s.clone()
            self._progress = {"key": snap.key, "name": snap.name,
                              "phase": "start", "strategy": "",
                              "started_at": self._clock(),
                              "slot": self.slot, "custom": bool(only)}
            self._thread = threading.Thread(
                target=self._main, args=(snap, list(running or ()),
                                         list(proven or ()), only,
                                         list(first or ())),
                name="geneva-auto-search-%d" % self.slot, daemon=True)
            self._thread.start()
            return True

    def progress(self) -> dict:
        with self._lock:
            return dict(self._progress)

    def result(self):
        """Итог законченного подбора (забирается один раз) или ``None``."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return None
            out, self._result = self._result, None
            return out

    def cancel(self, wait: float = 30.0) -> None:
        """Прервать: задание geneva останавливается (checkpoint
        сохраняется), пробная группа снимается."""
        self._stop.set()
        try:
            if self.slot:
                self._gm().stop_auto_job(self.slot)
            elif self._gm().auto_job_running():
                self._gm().stop_search()
        except Exception as e:                      # noqa: BLE001
            log.debug("geneva-auto: стоп подбора: %s" % e, source="geneva")
        t = self._thread
        if t is not None:
            t.join(wait)

    # ── поток ──

    def _set(self, **kw) -> None:
        with self._lock:
            self._progress.update(kw)

    def _main(self, s: ga.Service, running: list, proven=(), only="",
              first=()) -> None:
        try:
            if only:
                res = self._custom(s, only)
            else:
                res = self._run(s, running, list(first) + list(proven))
        except Exception as e:                      # noqa: BLE001
            log.warning("geneva-auto: подбор %s: %s" % (s.name, e),
                        source="geneva")
            res = SearchResult(s.key, ERROR, detail=str(e)[:300])
        if self._stop.is_set() and res.outcome not in (APPLIED,):
            res.outcome = CANCELLED
        with self._lock:
            self._result = res
            self._progress["phase"] = "done"

    def _run(self, s: ga.Service, running: list, proven=()) -> SearchResult:
        found = self._found(s)
        ext, blobs = self._ext()
        rounds = [self._checked(r) for r in ga.candidate_rounds(
            s, running, found, list(proven) + self._db_proven(),
            self._library(), ext=ext, blobs=blobs, rnd=s.attempts)]
        rounds = [r for r in rounds if r]
        if len(rounds) == 2 and len(rounds[0]) % max(1, self.workers):
            # воркеры круга проверенных не простаивают: добираем его
            # первыми из остальных до кратного числа воркеров
            w = max(1, self.workers)
            room = w - len(rounds[0]) % w
            rounds[0] += rounds[1][:room]
            rounds[1] = rounds[1][room:]
            rounds = [r for r in rounds if r]
        # без пробы кандидат стоит UNPROBED_WAIT на живом трафике: весь
        # каталог занял бы часы — проверенные и первые из остальных
        flat = rounds[0] + (rounds[1][:BY_TRAFFIC_EXTRA]
                            if len(rounds) > 1 else []) if rounds else []
        if self._pr().judge(s) is None:
            return self._by_traffic(s, flat)
        spec = probe_spec(s)
        if spec is None:
            return self._by_traffic(s, flat)
        if self._external():
            # geneva_c 1.2+: проба в процессе, ответы по id в любом порядке
            cmd = external_probe(spec, self._measure)
        else:
            argv = probe_argv(s, python=self._python, script=self._script,
                              replay_file=self._replay_file(s))
            if argv is None:
                return self._by_traffic(s, flat)
            cmd = command_text(argv)
        tried = list(s.rejected or ())

        # 1. все известные кандидаты: сначала проверенные в этой сети,
        # потом остальные — каждый круг параллельно (eval --workers N)
        # eval берёт не больше EVAL_BATCH стратегий: длинный круг (с ext
        # методы zapret2 + библиотека) идёт частями, а не обрезается
        batches = [(n, r[i:i + EVAL_BATCH]) for n, r in enumerate(rounds)
                   for i in range(0, len(r), EVAL_BATCH)]
        for n, cands in batches:
            self._set(phase="quick" if n == 0 else "catalog",
                      total=len(cands))
            st = self._job("eval", s, cmd, strategies=cands)
            if st is None:
                return SearchResult(s.key, CANCELLED)
            if st.get("busy"):
                return SearchResult(s.key, BUSY, detail=st.get("error", ""))
            if st.get("status") == "error":
                return SearchResult(s.key, ERROR,
                                    detail=st.get("error") or "eval")
            if st.get("status") == "stopped":
                # остановили со страницы ручного подбора: не «не найдено»
                return SearchResult(s.key, BUSY, detail="подбор остановлен")
            good = passing(st.get("results"), skip=tried)
            tried += [x for x, _ in good]
            win = self._verify(s, good)
            if win is not None:
                win.tried = tried
                return win
            if self._stop.is_set():
                return SearchResult(s.key, CANCELLED)

        # 2. генетический подбор — с прошлого места
        ckpt = os.path.join(self._p()["auto"], slug(s.key) + ".ckpt")
        memo_path = os.path.join(self._p()["auto"], slug(s.key) + ".json")
        db = db_path(self._p()["auto"], s)
        seed_db(self._p().get("db", ""), db)
        memo = _read_json(memo_path)
        # важные сервисы подбираются глубже (issue #501): полная
        # глубина действует и на первый запуск, и на продолжение
        first_gens, more_gens = ga.evolve_depth(s)
        gens, resume = next_generations(memo, os.path.isfile(ckpt),
                                        first_gens, more_gens)
        self._set(phase="evolve", generations=gens,
                  total=ga.POPULATION * gens)
        st = self._job("evolve", s, cmd, checkpoint=ckpt, generations=gens,
                       resume=resume, db=db)
        if st is not None and resume and st.get("status") == "error":
            # checkpoint не подошёл (другой бинарник, другие параметры):
            # заново, а не «не найдено»
            gens, resume = first_gens, False
            st = self._job("evolve", s, cmd, checkpoint=ckpt,
                           generations=gens, resume=False, db=db)
        if st is None or (not st.get("busy") and
                          st.get("status") != "error"):
            # checkpoint соответствует прогону до gens поколений: и после
            # прерывания следующий подбор продолжит его, а не начнёт
            # заново
            _write_json(memo_path, {"generations": gens,
                                    "at": self._clock()})
        if st is None:
            return SearchResult(s.key, CANCELLED, tried=tried)
        if st.get("busy"):
            return SearchResult(s.key, BUSY, detail=st.get("error", ""))
        if st.get("status") in ("stopped", "interrupted"):
            return SearchResult(s.key, BUSY, tried=tried,
                                detail="подбор остановлен, продолжу")
        if st.get("status") == "not_blocked":
            return SearchResult(s.key, NOT_BLOCKED,
                                detail="без стратегии открылось")
        if st.get("status") == "error":
            return SearchResult(s.key, ERROR,
                                detail=st.get("error") or "evolve",
                                tried=tried)
        good = passing(st.get("results"), skip=tried)
        tried += [x for x, _ in good]
        win = self._verify(s, good)
        if win is not None:
            win.tried = tried
            return win
        return SearchResult(s.key, NOT_FOUND, tried=tried,
                            detail="ни одна стратегия не прошла")

    def _custom(self, s: ga.Service, strategy: str) -> SearchResult:
        """Стратегия пользователя: пробная группа на трафике сервиса и
        проба с обходом (без пробы — поток клиента)."""
        if self._pr().judge(s) is None or probe_spec(s) is None:
            return self._by_traffic(s, [strategy])
        win = self._verify(s, [(strategy, ga.FIT_OK)])
        if win is not None:
            win.detail = "стратегия пользователя: " + win.detail
            return win
        if self._stop.is_set():
            return SearchResult(s.key, CANCELLED)
        return SearchResult(s.key, NOT_FOUND, tried=[strategy],
                            detail="стратегия пользователя не прошла "
                                   "проверку")

    def _checked(self, cands: list) -> list:
        """Только то, что разбирает установленный geneva (``geneva
        check``): одна неразбираемая строка уронила бы весь ``eval -f``
        кодом 3. Канонический вид — как его напечатает geneva."""
        check = getattr(self._gm(), "check_strategy", None)
        if check is None:
            return cands
        out = []
        for c in cands:
            try:
                r = check(c)
            except Exception:                       # noqa: BLE001
                r = {"ok": True, "strategy": c}
            if r.get("ok"):
                canon = r.get("strategy") or c
                if canon not in out:
                    out.append(canon)
            else:
                log.info("geneva-auto: кандидат пропущен (%s): %s"
                         % (r.get("error", ""), c[:120]), source="geneva")
        return out

    def _found(self, s: ga.Service) -> list:
        """Стратегии с успехами на цели сервиса: из её своей базы и из
        общей (прежние версии, ручной подбор)."""
        out = []
        own = db_path(self._p()["auto"], s)
        for db in ((own,) if os.path.isfile(own) else ()) + ("",):
            try:
                top = self._gm().db_top(ga.search_target(s), 10,
                                        **({"db": db} if db else {})) or {}
            except Exception:                       # noqa: BLE001
                continue
            if not top.get("ok"):
                continue
            # Только с успехами: стратегии, которые уже проваливались на
            # этой цели, быстрый круг не ускорят.
            for i in top.get("items") or []:
                strat = i.get("strategy")
                if strat and int(i.get("ok") or 0) > 0 and strat not in out:
                    out.append(strat)
        return out

    def _db_proven(self) -> list:
        """Стратегии с успехами на любых целях базы оценок (ручной
        подбор и «Авто»): больше успехов — раньше."""
        # подбор «Авто» пишет в свою базу цели (auto/db/*.jsonl): их тоже,
        # свежие первыми и не больше DB_PROVEN_FILES (каждая — вызов geneva)
        dbs = [""]
        try:
            d = os.path.join(self._p()["auto"], "db")
            files = [os.path.join(d, f) for f in os.listdir(d)
                     if f.endswith(".jsonl")]
            files.sort(key=lambda f: -os.path.getmtime(f))
            dbs += files[:DB_PROVEN_FILES]
        except OSError:
            pass
        ok = {}
        for db in dbs:
            try:
                top = (self._gm().db_top("", 50, db=db) if db
                       else self._gm().db_top("", 50)) or {}
            except Exception:                       # noqa: BLE001
                continue
            for i in top.get("items") or []:
                if i.get("strategy") and _int(i.get("ok")) > 0:
                    ok[i["strategy"]] = ok.get(i["strategy"], 0) + \
                        _int(i.get("ok"))
        return sorted(ok, key=lambda x: -ok[x])

    def _library(self) -> list:
        """Вся библиотека исследований Geneva (``geneva library``)."""
        lib = getattr(self._gm(), "library", None)
        if lib is None:
            return []
        try:
            res = lib() or {}
        except Exception:                           # noqa: BLE001
            return []
        return [str(i.get("strategy") or "") for i in res.get("items") or []
                if isinstance(i, dict) and i.get("strategy")]

    def _ext(self):
        """``(ext, фейки)``: знает ли geneva x-действия (``ext_xact``,
        geneva_c 2.0) и имена фейков zapret2, которые она получит."""
        if self._use_ext is not None:
            return self._use_ext
        try:
            feats = self._gm().detect().get("features") or []
        except Exception:                           # noqa: BLE001
            return False, []
        if geneva_ext.FEATURE not in feats:
            return False, []
        return True, [n for n, _ in geneva_ext.blob_files()]

    def _external(self) -> bool:
        """Установленный geneva отвечает внешней пробе с несколькими
        воркерами (``external_workers``, geneva_c 1.2)."""
        if self._use_external is not None:
            return bool(self._use_external)
        try:
            feats = self._gm().detect().get("features") or []
        except Exception:                           # noqa: BLE001
            return False
        return EXTERNAL_FEATURE in feats

    def _replay_file(self, s: ga.Service) -> str:
        if not s.replay:
            return ""
        path = os.path.join(self._p()["auto_runtime"],
                            slug(s.key) + ".b64")
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="ascii") as f:
                f.write(s.replay)
        except OSError as e:
            log.warning("geneva-auto: replay не записан: %s" % e,
                        source="geneva")
            return ""
        return path

    def _job(self, kind, s, cmd, *, strategies=None, checkpoint="",
             generations=ga.GENERATIONS, resume=False, db=""):
        """Задание geneva до конца; ``None`` — прервано, ``{"busy"}`` —
        слот занят."""
        probe = cmd if callable(cmd) else None
        params = job_params(s, cmd="" if probe else cmd,
                            checkpoint=checkpoint,
                            generations=generations,
                            workers=min(self.workers, len(strategies))
                            if strategies else self.workers,
                            probe="external" if probe else "exec",
                            slot=self.slot, split=self.split, db=db)
        gm = self._gm()
        # карточка «Авто» показывает, сколько проверок идёт разом
        self._set(workers=params["workers"], done=0,
                  probe=params["probe"])
        kw = {"answer": probe} if probe else {}
        r = gm.start_auto_job(kind, params, strategies=strategies,
                              resume=resume, **kw)
        if not r.get("ok"):
            if r.get("busy"):
                return {"busy": True, "error": r.get("error", "")}
            return {"status": "error", "error": r.get("error", "")}
        while not self._stop.wait(JOB_POLL):
            st = gm.auto_job_status(slot=self.slot) if self.slot \
                else gm.auto_job_status()
            self._set(generation=st.get("generation"),
                      generations=st.get("generations"),
                      done=st.get("done"), best=st.get("best", ""),
                      best_fitness=st.get("best_fitness"),
                      probing=st.get("probing"),
                      checked=st.get("checked"),
                      threads=st.get("workers"))
            if not st.get("running"):
                return st
        return None

    def _verify(self, s: ga.Service, good: list):
        """Проверить прошедшие на трафике сервиса: пробная группа и
        проба с обходом. Первая рабочая — итог."""
        if not good:
            return None
        if self._trial is None:
            strat, fit = good[0]
            return SearchResult(s.key, APPLIED, strategy=strat, fitness=fit,
                                detail="прошла оценку geneva")
        for strat, fit in good[:VERIFY_TOP]:
            if self._stop.is_set():
                return None
            self._set(phase="verify", strategy=strat)
            if not self._trial(s, strat):
                continue
            # Одна удачная загрузка (DPI пропускает часть соединений) —
            # ещё не рабочий обход: TRIAL_PASSES проверок подряд.
            passes, text = 0, ""
            for _ in range(TRIAL_PASSES):
                if self._stop.wait(TRIAL_SETTLE):
                    break
                confirm, text = self._pr().check(s, through_bypass=True)
                if confirm != ga.C_NOT_BLOCKED:
                    break
                passes += 1
            if passes >= TRIAL_PASSES:
                ok, why = self._check_related(s, strat)
                if self._stop.is_set():
                    break
                if ok is not False:
                    return SearchResult(s.key, APPLIED, strategy=strat,
                                        fitness=fit, detail=text)
                log.info("geneva-auto: %s — сайт открылся, но не загрузились "
                         "связанные ресурсы (%s), пробую дальше"
                         % (s.name, why), source="geneva")
                continue
            if self._stop.is_set():
                break
            log.info("geneva-auto: %s — стратегия не подтвердилась на "
                     "трафике (%s)" % (s.name, text), source="geneva")
        self._trial(s, None)
        return None

    def _check_related(self, s: ga.Service, strat: str):
        """Итоговая проверка: связанные ресурсы сайта (его другие имена
        и семейство) грузятся через пробную стратегию. ``(ok, текст)``:
        ``False`` — какой-то не загрузился; ``None`` — проверять нечего
        (не сайт на 443, нет процесса «по имени», выключено) или процесс
        «по имени» за это время перезапускался — тогда неудача не
        ставится стратегии в вину (её трафик шёл не через неё)."""
        from core import geneva_related as grel
        if self._related is None or not self.final_check or \
                s.kind != ga.WEB or s.port != 443:
            return None, ""
        try:
            info = self._related(s, strat)
        except Exception as e:                      # noqa: BLE001
            log.debug("geneva-auto: связанные ресурсы: %s" % e,
                      source="geneva")
            return None, ""
        if not info:
            return None, ""
        results = []
        try:
            hosts = list(info.get("hosts") or ())
            if not hosts or not info.get("pid"):
                return None, ""
            self._set(phase="related", strategy=strat)
            # новая стратегия перезапускает процесс «по имени»: пусть
            # первые соединения уже идут через него
            if self._stop.wait(grel.SETTLE):
                return None, ""
            results = self._pr().check_related(
                hosts, exclude=info.get("exclude"))
        finally:
            try:
                after = self._related(s, None) or {}
            except Exception:                       # noqa: BLE001
                after = {}
        ok, text = grel.summary(results)
        skipped = [h for h, v, _ in results if v == grel.NO_VERDICT]
        if skipped:
            log.info("geneva-auto: %s — не проверены (своя блокировка или "
                     "нет соединения): %s" % (s.name, ", ".join(skipped)),
                     source="geneva")
        # перезапуск (другой номер запуска) или падение (pid другой или
        # пропал) процесса «по имени»: трафик шёл не через стратегию
        if ok is False and (after.get("gen") != info.get("gen") or
                            after.get("pid") != info.get("pid")):
            log.info("geneva-auto: %s — процесс «по имени» перезапускался "
                     "во время проверки, связанные ресурсы не в счёт"
                     % s.name, source="geneva")
            return None, text
        if ok:
            log.info("geneva-auto: %s — загрузились и связанные ресурсы: %s"
                     % (s.name, text), source="geneva")
        return ok, text

    def _by_traffic(self, s: ga.Service, cands: list) -> SearchResult:
        """Сервис без пробы: кандидат за кандидатом, успех — успешный
        поток самого клиента."""
        if self._trial is None or self._ok_since is None:
            return SearchResult(s.key, NOT_FOUND,
                                detail="без пробы проверять нечем")
        tried = []
        for strat in cands:
            if self._stop.is_set():
                break
            self._set(phase="trial", strategy=strat)
            if not self._trial(s, strat):
                continue
            tried.append(strat)
            t0 = self._clock()
            deadline = t0 + UNPROBED_WAIT
            while not self._stop.wait(JOB_POLL):
                if self._ok_since(s.key, t0):
                    return SearchResult(s.key, APPLIED, strategy=strat,
                                        fitness=ga.FIT_OK, tried=tried,
                                        detail="поток клиента прошёл")
                if self._clock() >= deadline:
                    break
        self._trial(s, None)
        if self._stop.is_set():
            return SearchResult(s.key, CANCELLED, tried=tried)
        return SearchResult(s.key, NOT_FOUND, tried=tried,
                            detail="ни с одной стратегией поток не прошёл")


def _int(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _read_json(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_json(path: str, data: dict) -> None:
    try:
        from core.geneva_manager import _write_atomic
        _write_atomic(path, json.dumps(data))
    except OSError as e:
        log.warning("geneva-auto: %s не записан: %s" % (path, e),
                    source="geneva")

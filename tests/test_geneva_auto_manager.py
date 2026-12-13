# tests/test_geneva_auto_manager.py
"""
Менеджер режима «Авто» geneva (core/geneva_auto_manager.py) и его связь
с движками (core/bypass_engine.py, core/geneva_manager.py).

Без root и сети: наблюдение, пробы, подбор и процессы — фейки; Applier
настоящий (над фейками geneva и firewall), чтобы проверить, что
стратегия ложится только на адреса своего сервиса.
"""

import json
import os
import shutil
import tempfile
import threading
import unittest
from unittest import mock

import core.config_manager as cm_mod
from core import geneva_auto as ga
from core import geneva_auto_apply as ap
from core import geneva_auto_manager as am
from core import geneva_auto_search as gs
from tests.test_geneva_auto_fw import FakeFW, FakeGM, FakeProfilesGM
from tests.test_geneva_manager import _StubCase

DNS_IP = "93.184.216.53"
STRAT = "[UDP:dport:53]-tamper{DNS:qd:compress}-| \\/"


def dns_fail(t, i=0):
    return ga.Sample(key="dns:" + DNS_IP, kind=ga.DNS, transport="udp",
                     name="DNS " + DNS_IP, app="dns", ip=DNS_IP, port=53,
                     local_port=41000 + i, client="192.168.1.10", time=t,
                     health=ga.FAILED, why="запросы без ответа")


def web_ok(t):
    return ga.Sample(key="web:ok.example", kind=ga.WEB, transport="tcp",
                     name="ok.example", app="tls", ip="93.184.216.80",
                     port=443, client="192.168.1.10", time=t,
                     health=ga.OK, host="www.ok.example")


class FakeObserver:
    def __init__(self):
        self.slices = []
        self.last_stats = {}
        self.restored = 0
        self.exclude = None
        self.identify_calls = []
        self.done = []
        self.busy = False

    def names(self):
        return {"5.6.7.8": "cdn.example"}

    def check(self):
        return {"source": "fake"}

    def enable_accounting(self):
        return {"nf_conntrack_acct": True, "nf_conntrack_timestamp": True}

    def restore(self):
        self.restored += 1

    def set_exclude(self, ips):
        self.exclude = list(ips)

    def seed_keys(self, keys):
        self.seeded = list(keys)

    def slice(self, now=None):
        samples = self.slices.pop(0) if self.slices else []
        self.last_stats = {"connections": 40, "observed": len(samples)}
        return samples

    def identify_async(self, *a, **kw):
        self.identify_calls.append((a, kw))
        return True

    def identified(self):
        out, self.done = self.done, []
        return out


class FakeNat:
    """Ускорение NAT для тестов: включено и переключается."""

    def __init__(self, enabled=True, ok=True):
        self.enabled = enabled
        self.ok = ok
        self.calls = []

    def status(self):
        return {"supported": True, "platform": "keenetic",
                "enabled": self.enabled, "software": self.enabled,
                "hardware": False, "error": ""}

    def set(self, on):
        self.calls.append(on)
        self.enabled = on
        return dict(self.status(), ok=self.ok)


class FakeProbes:
    def __init__(self, answers=None):
        self.answers = answers or {}
        self.calls = []

    def check(self, s, through_bypass=False):
        self.calls.append((s.key, through_bypass))
        return self.answers.get(s.key, (ga.C_BLOCKED, "сброс"))


class FakeSearch:
    def __init__(self, outcome=gs.APPLIED, strategy=STRAT):
        self.outcome = outcome
        self.strategy = strategy
        self.started = []
        self._result = None
        self.workers = 0
        self.cancelled = 0

    @property
    def busy(self):
        return False

    def start(self, s, running=(), proven=(), only="", first=()):
        self.started.append((s.key, list(running)))
        self.proven = list(proven)
        self.only = only
        self.first = list(first)
        self._result = gs.SearchResult(s.key, self.outcome,
                                       strategy=self.strategy, fitness=396)
        return True

    def result(self):
        out, self._result = self._result, None
        return out

    def cancel(self, wait=0):
        self.cancelled += 1

    def progress(self):
        return {}


class _Base(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        saved = cm_mod._config_manager
        cm_mod._config_manager = cm_mod.ConfigManager(config_dir=self.tmp)
        cm_mod._config_manager.load()
        self.addCleanup(setattr, cm_mod, "_config_manager", saved)
        self.cfg = cm_mod._config_manager
        self.cfg.set("bypass", "engine", "geneva")
        self.cfg.save()
        self.path = os.path.join(self.tmp, "auto.json")
        self.obs = FakeObserver()
        self.probes = FakeProbes()
        self.search = FakeSearch()
        self.gmf = FakeGM()
        self.fwf = FakeFW()
        self.applier = ap.Applier(geneva=self.gmf, fw=self.fwf)
        self.gm = mock.Mock()
        self.gm.detect.return_value = {"installed": True, "proto_ok": True}
        self.gm.is_running.return_value = False
        self.clock = [100.0]

    def manager(self):
        return am.GenevaAutoManager(
            observer=self.obs, probes=self.probes, search=self.search,
            applier=self.applier, geneva=self.gm, cfg=self.cfg,
            clock=lambda: self.clock[0], path=self.path)


class TestSeedsBundled(_Base):
    """Набор известных стратегий из поставки: found() вливает его в
    imported.json один раз за версию набора, и он сразу в круге
    проверенных подбора."""

    def setUp(self):
        super().setUp()
        from core import geneva_share as share
        self.share = share
        self._orig_known = share.KNOWN_FILE
        known = os.path.join(self.tmp, "known.json")
        with open(known, "w", encoding="utf-8") as f:
            json.dump({"format": share.FORMAT, "version": 2,
                       "items": [{"strategy": STRAT,
                                  "services": ["youtube.com"]}]}, f)
        share.KNOWN_FILE = known
        self.addCleanup(setattr, share, "KNOWN_FILE", self._orig_known)
        # found() читает базу оценок движка — мок должен отвечать словарём
        self.gm.db_top.return_value = {"items": []}

    def test_found_seeds_once(self):
        m = self.manager()
        seeded = [r for r in m.found()["items"] if r.get("imported")]
        self.assertEqual(len(seeded), 1)
        self.assertEqual(seeded[0]["strategy"], STRAT)
        self.assertEqual(seeded[0]["services"][0]["name"], "youtube.com")
        self.assertTrue(os.path.exists(os.path.join(
            self.tmp, "auto", "known-seeded.json")))
        # повторный вызов — и новый менеджер того же state — не дублируют
        self.assertEqual(len([r for r in m.found()["items"]
                              if r.get("imported")]), 1)
        m2 = self.manager()
        self.assertEqual(len([r for r in m2.found()["items"]
                              if r.get("imported")]), 1)

    def test_proven_includes_bundled(self):
        m = self.manager()
        m._seed_known()
        self.assertIn(STRAT, m._proven())


class TestScenario(_Base):

    def test_blocked_resolver_end_to_end(self):
        m = self.manager()
        m.load()
        self.obs.slices = [[dns_fail(95, i) for i in range(3)] +
                           [web_ok(96)], [], []]
        # срез: подозрение → проба без обхода → блок → подбор
        m.tick(100.0)
        s = m.book.find("dns:" + DNS_IP)
        self.assertEqual(self.probes.calls, [("dns:" + DNS_IP, False)])
        self.assertEqual(s.status, ga.SEARCHING)
        self.assertEqual(self.search.started[0][0], "dns:" + DNS_IP)
        # переход сохранён сразу
        saved = json.load(open(self.path))
        self.assertEqual({x["key"]: x["status"] for x in saved["services"]}
                         ["dns:" + DNS_IP], ga.SEARCHING)

        # следующий срез: итог подбора → применение на адреса резолвера
        m.tick(115.0)
        s = m.book.find("dns:" + DNS_IP)
        self.assertEqual((s.status, s.strategy), (ga.APPLIED, STRAT))
        applied = self.fwf.applied[-1]
        self.assertEqual(len(applied), 1)
        group = list(applied.values())[0]
        self.assertEqual(group.strategy, STRAT)
        self.assertEqual(group.services, ["dns:" + DNS_IP])
        self.assertEqual(group.targets[0].addresses, [DNS_IP])
        self.assertEqual((group.targets[0].tcp_ports,
                          group.targets[0].udp_ports), ("53", "53"))
        self.assertEqual(self.gmf.groups, {340: STRAT})

        # состояние переживает перезапуск
        m2 = self.manager()
        m2.load()
        self.assertEqual(m2.book.find("dns:" + DNS_IP).status, ga.APPLIED)

        # выключение: группы и правила сняты, учёт возвращён
        st = m.status()
        self.assertEqual(st["book_cap"], ga.MAX_SERVICES)
        self.assertEqual(st["groups"][0]["strategy"], STRAT)
        self.assertEqual([x["key"] for x in st["services"]],
                         ["dns:" + DNS_IP])          # без «работает»
        self.assertEqual(len(m.status(all_services=True)["services"]), 2)
        m.disable()
        self.assertEqual(self.fwf.removed, 1)
        self.assertTrue(self.gmf.stopped_all)
        self.assertEqual(self.obs.restored, 1)
        self.assertFalse(am.auto_settings(self.cfg)["enabled"])

    def test_share_export_import_and_proven_order(self):
        m = self.manager()
        m.load()
        self.obs.slices = [[dns_fail(95, i) for i in range(3)], []]
        m.tick(100.0)
        m.tick(115.0)                        # STRAT применена к резолверу
        self.gm.db_top.return_value = {"ok": True, "items": []}
        doc = m.export_found()
        self.assertEqual(doc["format"], "zapret-gui/geneva-strategies")
        self.assertEqual(doc["items"][0]["strategy"], STRAT)
        self.assertNotIn("key", json.dumps(doc))           # без ключей
        imp = "[TCP:flags:PA]-fragment{tcp:-1:False}-| \\/"
        res = m.import_strategies("# от друга\n%s\nне стратегия\n" % imp)
        self.assertTrue(res["ok"])
        self.assertEqual((res["added"], len(res["errors"])), (1, 1))
        self.assertEqual(m.import_strategies(doc)["added"], 1)
        found = m.found()["items"]
        self.assertTrue(any(r.get("imported") and r["strategy"] == imp
                            for r in found))
        # рабочие у других сервисов — раньше импортированных
        proven = m._proven("web:other.example")
        self.assertEqual(proven[0], STRAT)
        self.assertIn(imp, proven)
        self.assertFalse(m.import_strategies("мусор")["ok"])
        # x-стратегия, которую этой geneva не запустить: сохраняется,
        # человеку — почему она пока не пробуется
        x = "[TCP:flags:PA]-xfake{blob=z2_tls_alert;ttl=3}-| \\/"
        self.gm.runnable.return_value = ([], [(x, "нужна geneva_c 2.0")])
        res = m.import_strategies(x)
        self.assertTrue(res["ok"])
        self.assertEqual(res["added"], 1)
        self.assertIn("geneva_c 2.0", res["errors"][0])
        self.gm.runnable.assert_called_with([x])
        self.assertTrue(m.remove_imported(x)["ok"])
        self.assertTrue(m.remove_imported(imp)["ok"])
        self.assertNotIn(imp, m._proven(""))

    def test_found_from_book_and_db_even_when_off(self):
        m = self.manager()
        m.load()
        self.obs.slices = [[dns_fail(95, i) for i in range(3)], []]
        m.tick(100.0)
        m.tick(115.0)                        # применено, сохранено
        self.gm.db_top.return_value = {"ok": True, "items": [
            {"strategy": "[TCP:flags:PA]-fragment{tcp:-1:False}-| \\/",
             "target": "https:rutor.info", "ok": 3}]}
        self.cfg.set("geneva", "strategy", STRAT)
        fresh = self.manager()               # режим не запущен: из файла
        res = fresh.found()
        self.assertTrue(res["ok"])
        self.assertEqual(res["items"][0]["strategy"], STRAT)
        self.assertTrue(res["items"][0]["working"])
        self.assertEqual(res["items"][0]["services"][0]["key"],
                         "dns:" + DNS_IP)
        self.assertEqual(res["items"][1]["targets"], ["rutor.info"])
        self.gm.db_top.assert_called_with("", 50)

    def test_not_blocked_and_ip_blocked(self):
        m = self.manager()
        m.load()
        self.probes.answers = {"dns:" + DNS_IP: (ga.C_IP_BLOCKED, "нет")}
        self.obs.slices = [[dns_fail(95, i) for i in range(2)]]
        m.tick(100.0)
        self.assertEqual(m.book.find("dns:" + DNS_IP).status, ga.IP_BLOCKED)
        self.assertEqual(self.search.started, [])

    def test_not_found_and_busy(self):
        self.search.outcome = gs.NOT_FOUND
        m = self.manager()
        m.load()
        self.obs.slices = [[dns_fail(95, i) for i in range(2)], []]
        m.tick(100.0)
        m.tick(115.0)
        s = m.book.find("dns:" + DNS_IP)
        self.assertEqual(s.status, ga.NOT_FOUND)
        self.assertEqual(s.next_check, 115.0 + ga.HOUR)

        self.search.outcome = gs.BUSY
        m.reset("dns:" + DNS_IP)
        self.obs.slices = [[dns_fail(120, i) for i in range(2)], []]
        m.tick(130.0)
        m.tick(145.0)
        self.assertEqual(m.book.find("dns:" + DNS_IP).status, ga.BLOCKED)
        self.assertGreater(m._search_wait, 145.0)

    def test_unprobed_service_needs_two_slices(self):
        m = self.manager()
        m.load()
        wg = [ga.Sample(key="ep:wireguard:udp:93.184.216.20:51820",
                        kind=ga.ENDPOINT, transport="udp", name="WG",
                        app="wireguard", ip="93.184.216.20", port=51820,
                        time=95 + i, health=ga.FAILED, why="нет ответа")
              for i in range(2)]
        self.obs.slices = [wg, []]
        m.tick(100.0)
        self.assertEqual(m.book.services[0].status, ga.SUSPECTED)
        self.assertEqual(self.probes.calls, [])
        m.tick(100.0 + ga.UNKNOWN_RECHECK + 1)
        self.assertEqual(self.search.started[0][0], wg[0].key)

    def test_identify_unknown_endpoint(self):
        m = self.manager()
        m.load()
        ep = [ga.Sample(key="ep:udp:udp:93.184.216.20:1194",
                        kind=ga.ENDPOINT, transport="udp", name="UDP",
                        app="udp", ip="93.184.216.20", port=1194,
                        time=95 + i, health=ga.FAILED, why="нет ответа")
              for i in range(2)]
        self.obs.slices = [ep, []]
        m.tick(100.0)
        self.assertEqual(len(self.obs.identify_calls), 1)
        args, _kw = self.obs.identify_calls[0]
        self.assertEqual(args[:4], (ep[0].key, "93.184.216.20", 1194, "udp"))
        self.obs.done = [{"key": ep[0].key, "app": "openvpn",
                          "replay": [b"\x38abc"], "host": ""}]
        m.tick(115.0)
        s = m.book.find(ep[0].key)
        self.assertEqual(s.app, "openvpn")
        self.assertTrue(s.can_replay)
        self.assertEqual(len(self.obs.identify_calls), 1)   # не повторяет

    def test_trial_callback_and_ok_since(self):
        m = self.manager()
        m.load()
        self.obs.slices = [[web_ok(96)]]
        m.tick(100.0)
        self.assertTrue(m._ok_since("web:ok.example", 90))
        self.assertFalse(m._ok_since("web:ok.example", 97))
        m.book.feed([dns_fail(98)], 100.0)
        s = m.book.find("dns:" + DNS_IP)
        self.assertTrue(m._trial_cb(s, STRAT))
        group = self.fwf.applied[-1][340]
        self.assertEqual(group.services, ["dns:" + DNS_IP])
        self.assertTrue(m._trial_cb(s, None))
        self.assertEqual(self.fwf.applied[-1], {})

    def test_trial_is_part_of_applied_plan(self):
        m = self.manager()
        m.load()
        m.book.feed([dns_fail(98)], 100.0)
        s = m.book.find("dns:" + DNS_IP)
        self.assertTrue(m._trial_cb(s, STRAT))
        n = len(self.fwf.applied)
        m._apply(101.0)                    # тот же план с пробой — повтора нет
        self.assertEqual(len(self.fwf.applied), n)
        m._trials = {}                     # проба снята мимо _trial_cb
        m._apply(102.0)                    # — план другой, применяется сразу
        self.assertEqual(len(self.fwf.applied), n + 1)
        self.assertEqual(self.fwf.applied[-1], {})

    def test_offload_warning(self):
        m = self.manager()
        m.load()
        self.obs.slices = [[web_ok(96)], [web_ok(110)]]
        m.tick(100.0)
        self.assertFalse(m.status()["offload"])
        self.obs.last_stats = {}
        orig = self.obs.slice

        def with_offload(now=None):
            out = orig(now)
            self.obs.last_stats["offload"] = 2
            return out
        self.obs.slice = with_offload
        m.tick(115.0)
        st = m.status()
        self.assertTrue(st["offload"])
        self.assertTrue(any("offloading" in j["text"] for j in m.journal))

    def test_trial_after_disable_does_not_reapply(self):
        m = self.manager()
        m.load()
        m.book.feed([dns_fail(98)], 100.0)
        s = m.book.find("dns:" + DNS_IP)
        m._stop.set()                      # режим выключается
        n = len(self.fwf.applied)
        self.assertFalse(m._trial_cb(s, None))
        self.assertFalse(m._trial_cb(s, STRAT))
        self.assertEqual(len(self.fwf.applied), n)

    def test_firewall_requirements_disable_mode(self):
        self.fwf.ok = False
        m = self.manager()
        m.load()
        m.book = ga.Book([ga.Service(
            key="dns:" + DNS_IP, kind=ga.DNS, transport="udp",
            status=ga.APPLIED, strategy=STRAT, applied_at=1,
            addresses=[{"ip": DNS_IP, "seen": 1}]).to_dict()])
        done = threading.Event()
        with mock.patch.object(m, "disable",
                               side_effect=lambda r: done.set()):
            m.tick(100.0)
            self.assertTrue(done.wait(5))
        self.assertIn("opkg", m.problems[0])

    def applied_manager(self):
        m = self.manager()
        m.load()
        m.book = ga.Book([ga.Service(
            key="dns:" + DNS_IP, kind=ga.DNS, transport="udp",
            status=ga.APPLIED, strategy=STRAT, applied_at=1,
            addresses=[{"ip": DNS_IP, "seen": 1}]).to_dict()])
        m.tick(100.0)
        return m

    def test_rules_removed_by_firmware_restored_at_once(self):
        """Keenetic: NDMS снёс ZGGA_* — правила ставятся заново на
        следующем срезе (не через APPLY_EVERY), без пробы и без отказа
        от стратегии."""
        m = self.applied_manager()
        n = len(self.fwf.applied)
        s = m.book.find("dns:" + DNS_IP)
        s.status = ga.DEGRADED              # провалы за время без правил
        self.fwf.lost = ["iptables POSTROUTING → ZGGA_POST"]
        m.tick(115.0)
        self.assertEqual(len(self.fwf.applied), n + 1)
        self.assertEqual((s.status, s.applied_at), (ga.APPLIED, 115.0))
        self.assertEqual(self.probes.calls, [])
        self.assertEqual(m.status()["rules_lost"], 1)
        self.assertIn("поставлены заново", m.journal[-1]["text"])
        # повтор в течение получаса — без новой записи журнала
        size = len(m.journal)
        self.fwf.lost = ["ipset geneva_auto_340_0_v4"]
        m.tick(130.0)
        self.assertEqual(len(self.fwf.applied), n + 2)
        self.assertEqual(len(m.journal), size)
        self.assertEqual(m.rules_lost, 2)
        # всё на месте — ничего не делается
        m.tick(145.0)
        self.assertEqual(len(self.fwf.applied), n + 2)

    def test_reassert_from_netfilter_hook(self):
        m = self.applied_manager()
        self.assertFalse(m.reassert_rules())       # режим не запущен
        with mock.patch.object(type(m), "running",
                               new_callable=mock.PropertyMock,
                               return_value=True):
            self.fwf.lost = ["iptables PREROUTING → ZGGA_PRE"]
            self.assertTrue(m.reassert_rules())
            self.assertFalse(m.reassert_rules())

    def test_apply_error_retried_next_slice(self):
        m = self.applied_manager()
        n = len(self.fwf.applied)
        res = {"ok": False, "error": "iptables: No chain"}
        with mock.patch.object(self.applier, "apply_services",
                               return_value=res) as call:
            m._applied_sig = None
            m.tick(115.0)
            m.tick(130.0)                  # первый повтор — сразу
            m.tick(145.0)                  # дальше — раз в APPLY_EVERY
            self.assertEqual(call.call_count, 2)
        self.assertEqual(len(self.fwf.applied), n)
        self.assertEqual(m.problems, ["iptables: No chain"])

    def test_slice_error_backoff(self):
        m = self.manager()
        m.load()
        self.obs.slice = mock.Mock(side_effect=OSError("conntrack пропал"))
        stop = threading.Event()
        waits = []

        def wait(t):
            waits.append(t)
            if len(waits) >= 6:
                stop.set()
            return stop.is_set()

        stop.wait = wait
        stop.is_set = lambda: len(waits) >= 6
        m._loop(stop)
        self.assertEqual(waits[:6], [15.0, 30.0, 60.0, 120.0, 240.0, 300.0])
        self.assertEqual(m.phase, "error")
        self.assertIn("conntrack пропал", m.problems[0])

    def test_save_throttled(self):
        m = self.manager()
        m.load()
        self.obs.slices = [[web_ok(96)], [web_ok(97)], [web_ok(98)]]
        m.tick(100.0)
        first = os.path.getmtime(self.path)
        os.utime(self.path, (1, 1))
        self.clock[0] = 110.0
        m.tick(110.0)             # статусы те же: раньше минуты не пишем
        self.assertEqual(os.path.getmtime(self.path), 1)
        self.clock[0] = 170.0
        m.tick(170.0)
        self.assertNotEqual(os.path.getmtime(self.path), 1)
        del first

    def test_suspend_resume(self):
        m = self.manager()
        m.load()
        m._thread = mock.Mock(is_alive=lambda: True)
        self.assertTrue(m.suspend("scanner"))
        self.assertEqual(self.fwf.removed, 1)
        self.obs.slices = [[dns_fail(95, i) for i in range(3)]]
        m.tick(100.0)
        self.assertEqual(self.probes.calls, [])     # на паузе не пробует
        self.assertEqual(m.phase, "suspended")
        m.resume("scanner")
        self.assertEqual(m.suspended, "")


class TestAccounting(_Base):
    """Плашка про учёт пакетов — по данным среза, не по sysctl."""

    def started(self, acct):
        self.obs.enable_accounting = lambda: acct
        m = self.manager()
        m.load()
        with mock.patch.object(am.threading.Thread, "start"):
            m._start()
        return m

    def stats(self, counted, total=40):
        def sl(now=None):
            self.obs.last_stats = {"connections": total, "observed": 0,
                                   "counted": counted}
            return []
        self.obs.slice = sl

    def acct(self, m):
        return [p for p in m.problems if p.startswith(am.ACCT_PROBLEM)]

    def test_keenetic_no_sysctl_but_counters(self):
        m = self.started({"nf_conntrack_acct": None,
                          "nf_conntrack_timestamp": None})
        self.assertEqual(m.problems, [])
        self.stats(counted=12)
        m.tick(100.0)
        self.assertEqual(m.problems, [])

    def test_no_counters_warns_then_clears(self):
        m = self.started({"nf_conntrack_acct": None,
                          "nf_conntrack_timestamp": None})
        self.stats(counted=0)
        m.tick(100.0)
        m.tick(115.0)
        self.assertEqual(len(self.acct(m)), 1)
        self.assertNotIn("не прошла", self.acct(m)[0])
        warned = [j for j in m.journal
                  if j["text"].startswith(am.ACCT_PROBLEM)]
        self.assertEqual(len(warned), 1)        # не на каждом срезе
        self.stats(counted=3)
        m.tick(130.0)
        self.assertEqual(self.acct(m), [])

    def test_write_failed_named_honestly(self):
        m = self.started({"nf_conntrack_acct": False,
                          "nf_conntrack_timestamp": True})
        self.assertEqual(m.problems, [])        # ждём срез
        self.stats(counted=0)
        m.tick(100.0)
        self.assertIn("запись nf_conntrack_acct=1 не прошла",
                      self.acct(m)[0])

    def test_write_failed_but_counters_present(self):
        m = self.started({"nf_conntrack_acct": False})
        self.stats(counted=5)
        m.tick(100.0)
        self.assertEqual(m.problems, [])

    def test_empty_table_decides_nothing(self):
        m = self.started({"nf_conntrack_acct": None})
        self.stats(counted=0, total=0)
        m.tick(100.0)
        self.assertEqual(m.problems, [])


class TestEnable(_Base):

    def test_needs_confirm_to_switch_engine(self):
        self.cfg.set("bypass", "engine", "nfqws2")
        m = self.manager()
        with mock.patch("core.bypass_engine._nfqws_busy", return_value={}):
            r = m.enable()
        self.assertFalse(r["ok"])
        self.assertEqual(r["error_code"], "need_confirm")
        self.assertEqual(r["need_confirm"], ["engine"])
        self.assertFalse(m.running)

        def switch(target, start=True):
            self.cfg.set("bypass", "engine", target)
            return {"ok": True}

        with mock.patch("core.bypass_engine._nfqws_busy", return_value={}), \
                mock.patch("core.bypass_engine.switch",
                           side_effect=switch) as sw:
            r = m.enable(confirm=True)
        self.assertTrue(r["ok"], r)
        sw.assert_called_once_with("geneva", start=False)
        self.assertTrue(m.running)
        self.assertTrue(am.auto_settings(self.cfg)["enabled"])
        m.disable()
        self.assertFalse(m.running)

    def test_refused_when_nfqws_busy_or_no_conntrack(self):
        m = self.manager()
        with mock.patch("core.bypass_engine._nfqws_busy",
                        return_value={"reason": "идёт сканер"}):
            r = m.enable(confirm=True)
        self.assertEqual(r["error_code"], "busy")
        from core.geneva_auto_observer import ObserverError
        self.obs.check = mock.Mock(side_effect=ObserverError(
            "conntrack_tool_missing", "нет conntrack", "opkg install "
            "conntrack"))
        with mock.patch("core.bypass_engine._nfqws_busy", return_value={}):
            r = m.enable(confirm=True)
        self.assertEqual(r["error_code"], "conntrack_tool_missing")
        self.assertIn("opkg", r["hint"])
        self.assertFalse(m.running)

    def test_single_geneva_run_needs_confirm(self):
        self.gm.is_running.return_value = True
        m = self.manager()
        with mock.patch("core.bypass_engine._nfqws_busy", return_value={}):
            r = m.enable()
            self.assertEqual(r["need_confirm"], ["geneva_run"])
            r = m.enable(confirm=True)
        self.assertTrue(r["ok"])
        self.gm.stop.assert_called_once()
        m.disable()

    def test_enable_turns_off_nat_offload(self):
        # умолчание: «Авто» включается с выключенным ускорением NAT —
        # с ним geneva видит только начало соединений и подбор деградирует
        m = self.manager()
        nat = FakeNat(enabled=True)
        with mock.patch("core.bypass_engine._nfqws_busy", return_value={}), \
                mock.patch("core.nat_offload.get_nat_offload",
                           return_value=nat):
            r = m.enable(confirm=True)
        self.assertTrue(r["ok"], r)
        self.assertEqual(nat.calls, [False])
        self.assertFalse(m.status()["offload"])
        self.assertTrue(any("NAT выключено" in j["text"]
                            for j in m.journal))
        m.disable()

    def test_enable_keeps_offload_off(self):
        # уже выключено — ничего не переключаем, журнал чист
        m = self.manager()
        nat = FakeNat(enabled=False)
        with mock.patch("core.bypass_engine._nfqws_busy", return_value={}), \
                mock.patch("core.nat_offload.get_nat_offload",
                           return_value=nat):
            r = m.enable(confirm=True)
        self.assertTrue(r["ok"], r)
        self.assertEqual(nat.calls, [])
        m.disable()

    def test_enable_offload_failure_is_warning_not_error(self):
        # не выключилось — режим всё равно включён, предупреждение в журнале
        m = self.manager()
        nat = FakeNat(enabled=True, ok=False)
        with mock.patch("core.bypass_engine._nfqws_busy", return_value={}), \
                mock.patch("core.nat_offload.get_nat_offload",
                           return_value=nat):
            r = m.enable(confirm=True)
        self.assertTrue(r["ok"], r)
        self.assertEqual(nat.calls, [False])
        self.assertTrue(any("не выключилось" in j["text"]
                            for j in m.journal))
        m.disable()

    def test_lazy_nat_single_instance(self):
        # enable/boot и воркер _check_offload добираются до NatOffload из
        # разных потоков: ленивая инициализация под замком создаёт
        # ровно один экземпляр
        m = self.manager()
        nat = FakeNat(enabled=True)
        with mock.patch("core.nat_offload.get_nat_offload",
                        return_value=nat) as g:
            self.assertTrue(m._offload_config())
            self.assertTrue(m._offload_config())
        g.assert_called_once()
        self.assertIs(m._nat, nat)

    def test_boot(self):
        m = self.manager()
        with mock.patch("core.geneva_auto_fw.remove") as rm:
            m.boot()                       # выключен — снять остатки
        rm.assert_called_once()
        self.gm.auto_stop_all.assert_called_once()
        self.assertFalse(m.running)
        auto = dict(self.cfg.get("geneva", "auto"))
        auto["enabled"] = True
        self.cfg.set("geneva", "auto", auto)
        m.boot()
        self.assertTrue(m.running)
        m.shutdown()
        self.assertFalse(m.running)
        self.assertTrue(am.auto_settings(self.cfg)["enabled"])  # остаётся

    def test_boot_with_offload_turns_it_off(self):
        # после загрузки роутер мог включить ускорение сам (Keenetic:
        # PPE по умолчанию) — режим восстановлен, выключаем снова
        auto = dict(self.cfg.get("geneva", "auto"))
        auto["enabled"] = True
        self.cfg.set("geneva", "auto", auto)
        nat = FakeNat(enabled=True)
        with mock.patch("core.nat_offload.get_nat_offload",
                       return_value=nat):
            m = self.manager()
            m.boot()
        self.assertTrue(m.running)
        self.assertEqual(nat.calls, [False])
        self.assertFalse(m.status()["offload"])
        m.shutdown()

    def test_update_settings_from_page(self):
        m = self.manager()
        res = m.update_settings({"workers": 6, "max_groups": 2})
        self.assertEqual((res["workers"], res["max_groups"]), (6, 2))
        self.assertEqual(am.auto_settings(self.cfg)["workers"], 6)
        self.assertEqual(m.search().workers, 6)
        self.assertEqual(m.applier().max_groups, 2)
        self.assertEqual(m.status()["workers"], 6)
        # «Стратегий одновременно»: прежний потолок 8 не давал сохранить
        # 16 («max_groups: целое от 1 до 8»). Граница теперь — очередь-
        # пространство движка (340..403), поэтому 16 валидно, а выше
        # ENGINE_QUEUES_MAX — нет.
        self.assertTrue(m.update_settings({"max_groups": 16})["ok"])
        self.assertEqual(m.applier().max_groups, 16)
        for bad in ({"workers": 0}, {"workers": ga.ENGINE_WORKERS_MAX + 1},
                    {"max_groups": "3"}, {"workers": True},
                    {"max_groups": ga.MAX_GROUPS_LIMIT + 1}):
            self.assertFalse(m.update_settings(bad)["ok"], bad)
        self.assertEqual(am.auto_settings(self.cfg)["workers"], 6)
        # потолок — предел самого geneva_c (--ext-workers 1–64), не наш
        top = ga.ENGINE_WORKERS_MAX
        self.assertTrue(m.update_settings({"workers": top})["ok"])
        self.assertEqual(am.auto_settings(self.cfg)["workers"], top)
        self.assertEqual(m.search().workers, top)

    def test_update_settings_retry_cooldown(self):
        # issue #501: галка «кулдаун повторного подбора» — включена по
        # умолчанию, действует сразу и переживает перезапуск
        m = self.manager()
        st = am.auto_settings(self.cfg)
        self.assertTrue(st["retry_cooldown"])
        self.assertTrue(m.book.cooldown)
        res = m.update_settings({"retry_cooldown": False})
        self.assertTrue(res["ok"])
        self.assertFalse(res["retry_cooldown"])
        self.assertFalse(am.auto_settings(self.cfg)["retry_cooldown"])
        self.assertFalse(m.book.cooldown)          # книга узнала сразу
        # не-bool отклоняется, ничего не сохраняется
        self.assertFalse(m.update_settings({"retry_cooldown": "no"})["ok"])
        self.assertFalse(am.auto_settings(self.cfg)["retry_cooldown"])
        m.update_settings({"retry_cooldown": True})
        self.assertTrue(m.book.cooldown)
        # после перезапуска режима галка читается из конфига
        m.shutdown()
        m2 = self.manager()
        m2.update_settings({"retry_cooldown": False})
        m2.enable({"need_confirm": True})
        self.assertFalse(m2.book.cooldown)
        m2.shutdown()
        m3 = self.manager()
        m3._start()
        self.assertFalse(m3.book.cooldown)        # boot/_start тоже синит
        m3.shutdown()

    def test_update_tunnels_and_exclude(self):
        m = self.manager()
        obs = m.observer()
        res = m.update_settings({"help_tunnels": False,
                                 "exclude": "203.0.113.5, 2001:DB8::1\n"
                                            "203.0.113.5"})
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["exclude"], ["203.0.113.5", "2001:db8::1"])
        st = am.auto_settings(self.cfg)
        self.assertFalse(st["help_tunnels"])
        self.assertEqual(st["exclude"], ["203.0.113.5", "2001:db8::1"])
        self.assertFalse(obs.help_tunnels)
        self.assertIn("203.0.113.5", obs.exclude)
        self.assertEqual(m.status()["exclude"], st["exclude"])
        self.assertTrue(m.update_settings({"exclude": []})["ok"])
        self.assertEqual(obs.exclude, [])
        for bad in ({"help_tunnels": "no"}, {"exclude": "*google*"},
                    {"exclude": 5}):
            self.assertFalse(m.update_settings(bad)["ok"], bad)
        self.assertFalse(am.auto_settings(self.cfg)["help_tunnels"])

    def test_settings_limits(self):
        self.cfg.set("geneva", "auto", {"max_groups": 99, "workers": 0,
                                        "exclude": "x"})
        st = am.auto_settings(self.cfg)
        # кламп max_groups — в очередь-пространство движка (340..403)
        self.assertEqual((st["max_groups"], st["workers"], st["exclude"]),
                         (64, 1, []))


class TestEngineIntegration(_StubCase):

    def enable_auto(self):
        self.cfg.set("geneva", "auto", {"enabled": True})
        self.cfg.save()

    def test_single_run_and_manual_search_refused(self):
        self.enable_auto()
        self.cfg.set("geneva", "strategy", "[TCP:flags:PA]-drop-| \\/")
        for res in (self.mgr.start(),
                    self.mgr.start_search({"host": "blocked.example"}),
                    self.mgr.start_eval(["[TCP:flags:PA]-drop-| \\/"])):
            self.assertFalse(res["ok"])
            self.assertEqual(res["error_code"], "geneva_auto")
        self.assertFalse(self.mgr.is_running())

    def test_switch_to_nfqws_disables_auto(self):
        from core import bypass_engine as be
        fake = mock.Mock()
        fake.settings.return_value = {"enabled": True}
        with mock.patch.object(be, "_auto", return_value=fake), \
                mock.patch.object(be, "_nfqws_busy", return_value={}), \
                mock.patch.object(be, "_nfqws_running", return_value=False):
            be.switch("nfqws2", start=False)
        fake.disable.assert_called_once()

    def test_hold_suspends_auto(self):
        from core import bypass_engine as be
        fake = mock.Mock(running=True, suspended="")
        fake.suspend.return_value = True
        with mock.patch.object(be, "_auto", return_value=fake):
            self.assertEqual(be.hold_geneva_for("scanner"), "paused")
            fake.suspended = "scanner"
            be.release_geneva_hold("scanner")
        fake.suspend.assert_called_once_with("scanner")
        fake.resume.assert_called_once_with("scanner")

    def test_overview_has_auto(self):
        from core import bypass_engine as be
        fake = mock.Mock()
        fake.summary.return_value = {"enabled": True, "phase": "watching"}
        with mock.patch.object(be, "_auto", return_value=fake), \
                mock.patch("core.geneva_auto_manager."
                           "get_geneva_auto_manager", return_value=fake):
            ov = be.overview()
        self.assertEqual(ov["geneva"]["auto"]["phase"], "watching")


class TestProfilesPlanSig(_Base):
    """Подпись плана профилей: новый адрес CDN — новый план.

    Процесс профилей сам не перезапускается (подпись у него — имена и
    стратегии), поэтому адреса обязаны быть в подписи менеджера: иначе
    новые адреса попадут в ipset-файл только через ``APPLY_EVERY``.
    """

    def setUp(self):
        super().setUp()
        self.gmf = FakeProfilesGM()
        self.applier = ap.Applier(geneva=self.gmf, fw=FakeFW())

    def test_new_address_changes_the_plan(self):
        m = self.manager()
        s = ga.Service(key="web:a.example", kind=ga.WEB, status=ga.APPLIED,
                       strategy=STRAT, addresses=[{"ip": "93.184.216.1",
                                                   "seen": 1}],
                       ports=[443])
        first = m._plan_sig([s.clone()])
        s.addresses.append({"ip": "93.184.216.2", "seen": 2})
        second = m._plan_sig([s.clone()])
        self.assertNotEqual(first, second)
        self.assertIn("93.184.216.2", second)

    def test_engine_signature_ignores_addresses(self):
        """Перезапуска нет: файлы перечитываются ``reload_lists``."""
        m = self.manager()
        s = ga.Service(key="web:a.example", kind=ga.WEB, status=ga.APPLIED,
                       strategy=STRAT, addresses=[{"ip": "93.184.216.1",
                                                   "seen": 1}],
                       ports=[443])
        profs = ga.plan_profiles([s])
        sig = "\n".join("%s %s" % (p.name, p.strategy) for p in profs)
        s.addresses.append({"ip": "93.184.216.2", "seen": 2})
        again = "\n".join("%s %s" % (p.name, p.strategy)
                           for p in ga.plan_profiles([s]))
        self.assertEqual(sig, again)


class TestProfilesSearchSlots(_Base):
    """Подборы рядом в режиме профилей: групп нет — только слоты.

    Старый предел — свободные группы NFQUEUE (у каждого подбора своя).
    У профилей очередь у всех одна (диапазон процесса), а пробная стратегия
    — такой же профиль, поэтому ограничивать должно лишь число слотов,
    иначе после восьми найденных стратегий подборы встают навсегда.
    """

    def setUp(self):
        super().setUp()
        self.gmf = FakeProfilesGM()
        self.applier = ap.Applier(geneva=self.gmf, fw=FakeFW())
        raw = dict(self.cfg.get("geneva", "auto", default={}) or {})
        raw.update(split_workers=True, workers=8, max_groups=8)
        self.cfg.set("geneva", "auto", raw)

    def _m(self):
        m = self.manager()
        for i in range(8):
            s = ga.Service(key="web:s%d.example" % i, kind=ga.WEB,
                           status=ga.APPLIED, strategy=STRAT + ("-%d" % i),
                           addresses=[{"ip": "10.0.0.%d" % (i + 1),
                                       "seen": 1}], ports=[443])
            m.book._services[s.key] = s
        return m

    def test_all_workers_are_slots_when_profiles(self):
        """Группы не мешают: предел — слоты (очереди 311–314 и блоки
        портов), то есть ``MAX_SEARCHES``, а не занятые группы."""
        m = self._m()
        self.assertEqual(m._search_slots(), min(8, am.MAX_SEARCHES))
        raw = dict(self.cfg.get("geneva", "auto", default={}) or {})
        raw.update(workers=2)
        self.cfg.set("geneva", "auto", raw)
        self.assertEqual(m._search_slots(), 2)

    def test_groups_still_limit_the_old_way(self):
        self.gmf.feature = False            # движок без ext_profile
        m = self._m()
        self.assertEqual(m._search_slots(), 1)   # 8 групп заняты

    def test_without_split_one(self):
        self.cfg.set("geneva", "auto", {"split_workers": False,
                                        "workers": 8, "max_groups": 8})
        m = self._m()
        self.assertEqual(m._search_slots(), 1)


class TestDetectorJournal(_Base):
    """Детектор не поднялся — одна строка в журнале, а не поток.

    Лог geneva приносит метки времени («2026-11-21 17:25:13.768 error
    engine: …»), и если класть хвост в ключ дедупликации целиком, каждая
    попытка выглядит новой — журнал забивается одинаковыми ошибками
    (именно так и было до правки).
    """

    TAIL = ("2026-11-21 17:25:13.582 warn run: --mark 0x20000000 shares | "
            "2026-11-21 17:25:13.768 error engine: cannot bind NFLOG group "
            "349: Invalid argument")

    def _m(self, ensure_result):
        m = self.manager()
        self.gm.auto_observer_pid.return_value = None
        self.gm.auto_observer_ensure.return_value = ensure_result
        return m

    def _warnings(self, m):
        return [x for x in m.journal if x["level"] == "warning"]

    def test_timestamps_do_not_make_a_new_error(self):
        m = self._m({"ok": False, "pid": None, "action": "crash",
                     "reason": "crash", "error": self.TAIL})
        m._detector(100.0)
        self.assertEqual(len(self._warnings(m)), 1)
        # тот же отказ, но с другими метками времени и через ретрай
        self.gm.auto_observer_ensure.return_value = {
            "ok": False, "pid": None, "action": "crash", "reason": "crash",
            "error": self.TAIL.replace("17:25:13", "18:41:07")}
        m._detector(1000.0)
        self.assertEqual(len(self._warnings(m)), 1)

    def test_different_reason_is_new(self):
        m = self._m({"ok": False, "pid": None, "action": "crash",
                     "reason": "crash", "error": self.TAIL})
        m._detector(100.0)
        self.gm.auto_observer_ensure.return_value = {
            "ok": False, "pid": None, "action": "crash", "reason": "crash",
            "error": "2026-11-21 17:26:00.001 error engine: exit 4"}
        m._detector(1000.0)
        self.assertEqual(len(self._warnings(m)), 2)

    def test_no_nflog_is_one_line_and_one_problem(self):
        m = self._m({"ok": True, "pid": None, "action": "disabled",
                     "reason": "no_nflog", "error": self.TAIL})
        m._detector(100.0)
        m._detector(130.0)
        m._detector(200.0)
        warnings = self._warnings(m)
        self.assertEqual(len(warnings), 1)
        self.assertIn("NFLOG", warnings[0]["text"])
        self.assertEqual(len([p for p in m.problems if "NFLOG" in p]), 1)
        self.assertEqual(m.detector["reason"], "no_nflog")
        # перезапуск не назначается — подсистема ядра сама не появится
        self.assertEqual(m._detector_retry, 0.0)

    def test_unsupported_engine_is_silent(self):
        m = self._m({"ok": True, "pid": None, "action": "unsupported",
                     "reason": "unsupported"})
        m._detector(100.0)
        self.assertEqual(self._warnings(m), [])
        self.assertEqual(m.problems, [])
        self.assertFalse(m.detector["supported"])

    def test_success_clears_problem(self):
        m = self._m({"ok": True, "pid": None, "action": "disabled",
                     "reason": "no_nflog", "error": self.TAIL})
        m._detector(100.0)
        self.assertTrue(m.problems)
        self.gm.auto_observer_ensure.return_value = {
            "ok": True, "pid": 123, "action": "started"}
        self.gm.auto_observer_status.return_value = {"ok": True}
        m._detector(200.0)
        self.assertEqual([p for p in m.problems if "NFLOG" in p], [])
        self.assertFalse(m._nflog_noted)

    def test_retry_throttle_skips_restart(self):
        m = self._m({"ok": False, "pid": None, "action": "crash",
                     "reason": "crash", "error": "error engine: exit 4"})
        m._detector(100.0)
        self.gm.auto_observer_ensure.reset_mock()
        m._detector(110.0)                     # раньше DETECTOR_RETRY
        self.assertEqual(self.gm.auto_observer_ensure.call_count, 0)
        m._detector(100.0 + am.DETECTOR_RETRY + 1)
        self.assertEqual(self.gm.auto_observer_ensure.call_count, 1)

    def test_reason_text_strips_timestamps(self):
        m = self.manager()
        text = m._detector_reason_text({"error": self.TAIL})
        self.assertNotIn("2026-11-21", text)
        self.assertIn("cannot bind NFLOG group", text)
        self.assertEqual(m._detector_reason_text({}), "неизвестно")


class TestWorkersSuggestAndNames(_Base):
    """Кнопка «Авто» у числа «потоков»: сервер только считает по железу.
    И «работающие стратегии» показывают имена (домены), а не адреса:
    книга помнит имя сервиса, наблюдение подсказывает имя адресу."""

    def test_workers_suggest_passes_hardware(self):
        with mock.patch.object(am.ga, "suggest_workers",
                               return_value=(3, 512.0)) as sg, \
             mock.patch.object(am.os, "cpu_count", return_value=2):
            res = self.manager().workers_suggest()
        self.assertTrue(res["ok"])
        self.assertEqual((res["workers"], res["cpu"],
                          res["mem_available_mb"]), (3, 2, 512))
        # формуле — ядра и meminfo, странице — числа
        self.assertEqual(sg.call_args[0][0], 2)
        self.assertIn("MemAvailable", sg.call_args[0][1])

    def test_workers_suggest_reads_real_meminfo_shape(self):
        res = self.manager().workers_suggest()
        self.assertTrue(res["ok"])
        self.assertGreaterEqual(res["workers"], 1)
        self.assertLessEqual(res["workers"], ga.WORKERS_SUGGEST_MAX)
        self.assertGreaterEqual(res["cpu"], 1)
        self.assertGreaterEqual(res["mem_available_mb"], 0)

    def test_profile_names_prefer_the_book(self):
        m = self.manager()
        named = ga.Service(key="web:a.example", kind=ga.WEB,
                           status=ga.APPLIED, name="a.example",
                           addresses=[{"ip": "1.2.3.4", "seen": 1}],
                           ports=[443])
        m.book._services[named.key] = named
        self.assertEqual(m._profile_names(["web:a.example"]),
                         ["a.example"])

    def test_profile_names_fall_back_to_observer_then_key(self):
        m = self.manager()
        # адресный сервис без имени: имя знает наблюдение (DNS-кэш)
        s = ga.Service(key="ep:web:tcp:5.6.7.8:443", kind=ga.WEB,
                       status=ga.APPLIED, transport="tcp",
                       addresses=[{"ip": "5.6.7.8", "seen": 1}],
                       ports=[443])
        m.book._services[s.key] = s
        unknown = ga.Service(key="ep:web:tcp:9.9.9.9:443", kind=ga.WEB,
                              status=ga.APPLIED, transport="tcp",
                              addresses=[{"ip": "9.9.9.9", "seen": 1}],
                              ports=[443])
        m.book._services[unknown.key] = unknown
        self.assertEqual(m._profile_names(
            ["ep:web:tcp:5.6.7.8:443", "ep:web:tcp:9.9.9.9:443",
             "gone:x"]),
            ["cdn.example", "ep:web:tcp:9.9.9.9:443", "gone:x"])

    def test_status_groups_carry_names(self):
        """Страница показывает имена из status(): адреса уходят в
        подсказку (title), имена — в строку."""
        m = self.manager()
        named = ga.Service(key="web:a.example", kind=ga.WEB,
                           status=ga.APPLIED, name="a.example",
                           addresses=[{"ip": "1.2.3.4", "seen": 1}],
                           ports=[443])
        m.book._services[named.key] = named
        with m._lock:
            m._applier.last = {
                "mode": "profiles",
                "profiles": [{"name": "p1", "strategy": "S",
                              "services": ["web:a.example"],
                              "targets": ["1.2.3.4:443 tcp"]}]}
        st = m.status()
        self.assertEqual(st["groups"][0]["names"], ["a.example"])


if __name__ == "__main__":
    unittest.main()

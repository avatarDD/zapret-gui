"""Обмен найденными стратегиями geneva (core/geneva_share)."""

import json
import os
import tempfile
import unittest

from core import geneva_share as sh

TCP = "[TCP:flags:PA]-fragment{tcp:-1:False}-| \\/"
UDP = "[UDP:sport:*]-duplicate(tamper{UDP:load:corrupt},)-| \\/"


class TestExport(unittest.TestCase):

    def test_only_strategies_and_names(self):
        doc = sh.build_export([
            {"strategy": TCP, "fitness": 396,
             "services": [{"key": "port:udp:192.168.1.10:6881",
                           "name": "youtube.com"}],
             "targets": ["rutor.info"]},
            {"strategy": UDP, "services": []},
            {"strategy": ""}], now=0)
        self.assertEqual(doc["format"], sh.FORMAT)
        self.assertEqual(doc["exported_at"], "1970-01-01T00:00:00Z")
        self.assertEqual(len(doc["items"]), 2)
        self.assertEqual(doc["items"][0]["services"],
                         ["youtube.com", "rutor.info"])
        self.assertEqual(doc["items"][1]["transport"], "udp")
        self.assertNotIn("192.168.1.10", json.dumps(doc))


class TestImport(unittest.TestCase):

    def test_round_trip(self):
        doc = sh.build_export([{"strategy": TCP,
                                "services": [{"name": "a.ru"}]}])
        rows, errors = sh.parse_import(json.dumps(doc))
        self.assertEqual(errors, [])
        self.assertEqual(rows, [{"strategy": TCP, "services": ["a.ru"]}])
        rows, _ = sh.parse_import(doc)
        self.assertEqual(rows[0]["strategy"], TCP)

    def test_plain_text_and_errors(self):
        rows, errors = sh.parse_import(
            "# мой список\n%s\n\n%s\nне стратегия\n%s\n" % (TCP, UDP, TCP))
        self.assertEqual([r["strategy"] for r in rows], [TCP, UDP])
        self.assertEqual(len(errors), 1)

    def test_rejects(self):
        self.assertEqual(sh.parse_import('{"format": "other"}')[0], [])
        self.assertEqual(sh.parse_import("{bad json")[0], [])
        self.assertEqual(sh.parse_import("x" * (sh.MAX_BYTES + 1))[0], [])
        self.assertEqual(sh.parse_import(42)[0], [])


DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data",
                    "geneva")
X = "[TCP:flags:PA]-xfake{blob=z2_tls_clienthello_vk_com;ttl=3}-| \\/"


class TestVersion2(unittest.TestCase):
    """Версия 2 — x-стратегии geneva_c 2.0 (договор с Zapret2_AutoTuner)."""

    def test_export_marks_x_strategies(self):
        doc = sh.build_export([{"strategy": X, "services": ["vk.com"]},
                               {"strategy": TCP}], now=0)
        self.assertEqual(doc["version"], 2)
        x, plain = doc["items"]
        self.assertIs(x["ext"], True)
        self.assertEqual(x["blobs"], ["z2_tls_clienthello_vk_com"])
        self.assertNotIn("ext", plain)
        self.assertNotIn("blobs", plain)

    def test_golden_v2_round_trip(self):
        with open(os.path.join(DATA, "share-v2.json"), encoding="utf-8") as f:
            text = f.read()
        rows, errors = sh.parse_import(text)
        self.assertEqual(errors, [])
        self.assertEqual(len(rows), 4)
        self.assertTrue(rows[0]["ext"])
        self.assertEqual(rows[0]["blobs"], ["z2_tls_clienthello_vk_com"])
        self.assertTrue(rows[2]["ext"])
        self.assertNotIn("blobs", rows[2])
        self.assertNotIn("ext", rows[3])
        # экспорт тех же строк даёт тот же файл
        doc = sh.build_export([{"strategy": r["strategy"],
                                "services": r["services"],
                                "fitness": i.get("fitness")}
                               for r, i in zip(rows,
                                               json.loads(text)["items"])],
                              now=1794979200)
        self.assertEqual(doc, json.loads(text))

    def test_old_v1_export_still_imports(self):
        with open(os.path.join(DATA, "share-v1.json"), encoding="utf-8") as f:
            rows, errors = sh.parse_import(f.read())
        self.assertEqual(errors, [])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["services"], ["youtube.com",
                                               "googlevideo.com"])
        self.assertFalse(any(r.get("ext") for r in rows))

    def test_autotuner_export_imports(self):
        """Файл, записанный Zapret2_AutoTuner (GenevaShare.Build)."""
        with open(os.path.join(DATA, "autotuner-export-v2.json"),
                  encoding="utf-8") as f:
            rows, errors = sh.parse_import(f.read())
        self.assertEqual(errors, [])
        self.assertTrue(any(r.get("blobs") for r in rows))

    def test_fields_are_recomputed(self):
        """ext и blobs из файла не доверяются: считаются по стратегии."""
        rows, _ = sh.parse_import(json.dumps({
            "format": sh.FORMAT, "version": 2,
            "items": [{"strategy": TCP, "ext": True, "blobs": ["z2_x"]}]}))
        self.assertEqual(rows, [{"strategy": TCP, "services": []}])


class TestSeedKnown(unittest.TestCase):
    """Набор известных стратегий из поставки: вливается один раз за
    версию; удалённое человеком не возвращается, пока версия набора
    не поднимется."""

    def setUp(self):
        self._orig = sh.KNOWN_FILE
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.dir = self._dir.name

    def tearDown(self):
        sh.KNOWN_FILE = self._orig

    def _known(self, items):
        path = os.path.join(self.dir, "known.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"format": sh.FORMAT, "version": 2,
                       "items": items}, f, ensure_ascii=False, indent=1)
        sh.KNOWN_FILE = path
        return path

    def _store(self):
        return sh.ImportStore(os.path.join(self.dir, "auto",
                                           "imported.json"),
                               clock=lambda: 7.0)

    def _marker(self):
        return os.path.join(self.dir, "auto", "known-seeded.json")

    def test_seeds_once_and_marks(self):
        self._known([{"strategy": TCP, "services": ["a.ru"]},
                     {"strategy": UDP}])
        res = sh.seed_known(self._store(), self._marker())
        self.assertTrue(res["done"])
        self.assertEqual(res["added"], 2)
        self.assertEqual(len(self._store().load()), 2)
        with open(self._marker(), encoding="utf-8") as f:
            marker = json.load(f)
        self.assertEqual(marker["v"], sh.KNOWN_SEED_VERSION)
        # второй запуск — ничего не вливает и не ломает список
        self.assertEqual(sh.seed_known(self._store(), self._marker()),
                         {"done": False})
        self.assertEqual(len(self._store().load()), 2)

    def test_user_removal_survives(self):
        self._known([{"strategy": TCP}, {"strategy": UDP}])
        sh.seed_known(self._store(), self._marker())
        st = self._store()
        self.assertTrue(st.remove(TCP))
        self.assertEqual(sh.seed_known(st, self._marker()), {"done": False})
        self.assertEqual([i["strategy"] for i in st.load()], [UDP])

    def test_version_bump_resurrects_removals(self):
        """Подъём версии набора вливает его заново (решение релиза):
        удалённое человеком возвращается, маркер обновляется."""
        self._known([{"strategy": TCP}, {"strategy": UDP}])
        sh.seed_known(self._store(), self._marker())
        st = self._store()
        self.assertTrue(st.remove(TCP))
        old = sh.KNOWN_SEED_VERSION
        sh.KNOWN_SEED_VERSION = old + 1           # как после обновления
        try:
            res = sh.seed_known(st, self._marker())
        finally:
            sh.KNOWN_SEED_VERSION = old
        self.assertTrue(res["done"])
        self.assertIn(TCP, [i["strategy"] for i in st.load()])
        with open(self._marker(), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["v"], old + 1)

    def test_stale_marker_is_reseeded(self):
        """Маркер со старой версией — ещё не «посеяно»: набор
        вливается, маркер перезаписывается текущей версией."""
        self._known([{"strategy": TCP}])
        os.makedirs(os.path.dirname(self._marker()), exist_ok=True)
        with open(self._marker(), "w", encoding="utf-8") as f:
            json.dump({"v": sh.KNOWN_SEED_VERSION - 1, "at": 7.0}, f)
        res = sh.seed_known(self._store(), self._marker())
        self.assertTrue(res["done"])
        with open(self._marker(), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["v"], sh.KNOWN_SEED_VERSION)

    def test_newer_marker_is_reseeded(self):
        """Маркер СВЕЖЕ кода (откат после обновления) — та же ветка:
        любое расхождение версий вливает набор заново."""
        self._known([{"strategy": TCP}])
        os.makedirs(os.path.dirname(self._marker()), exist_ok=True)
        with open(self._marker(), "w", encoding="utf-8") as f:
            json.dump({"v": sh.KNOWN_SEED_VERSION + 1, "at": 7.0}, f)
        res = sh.seed_known(self._store(), self._marker())
        self.assertTrue(res["done"])
        with open(self._marker(), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["v"], sh.KNOWN_SEED_VERSION)

    def test_missing_file_leaves_no_marker(self):
        sh.KNOWN_FILE = os.path.join(self.dir, "нет-такого.json")
        res = sh.seed_known(self._store(), self._marker())
        self.assertFalse(res["done"])
        self.assertFalse(os.path.exists(self._marker()))
        # файл приехал — вливается
        self._known([{"strategy": TCP}])
        self.assertTrue(sh.seed_known(self._store(), self._marker())["done"])

    def test_broken_file_leaves_no_marker(self):
        path = os.path.join(self.dir, "broken.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write('{"format": "%s", "items": "не список"}' % sh.FORMAT)
        sh.KNOWN_FILE = path
        res = sh.seed_known(self._store(), self._marker())
        self.assertFalse(res["done"])
        self.assertFalse(os.path.exists(self._marker()))
        self.assertEqual(self._store().load(), [])

    def test_bundled_file_is_valid(self):
        """Сторож содержимого поставки: файл из коробки проходит
        парсер целиком и содержит стратегии обоих миров (обычные и
        x-стратегии geneva_c 2.0)."""
        rows, errors = sh.parse_import(open(sh.KNOWN_FILE,
                                            encoding="utf-8").read())
        self.assertEqual(errors, [])
        self.assertGreaterEqual(len(rows), 60)
        self.assertTrue(any(r.get("ext") for r in rows))
        self.assertTrue(any(not r.get("ext") for r in rows))
        self.assertTrue(all(r["services"] is not None for r in rows))


class TestStore(unittest.TestCase):

    def test_add_merge_remove(self):
        with tempfile.TemporaryDirectory() as d:
            st = sh.ImportStore(os.path.join(d, "auto", "imported.json"),
                                clock=lambda: 5.0)
            self.assertEqual(st.load(), [])
            self.assertEqual(st.add([{"strategy": TCP, "services": ["a"]}]),
                             {"added": 1, "total": 1})
            self.assertEqual(st.add([{"strategy": TCP, "services": ["b"]},
                                     {"strategy": UDP, "services": []}]),
                             {"added": 1, "total": 2})
            self.assertEqual(st.load()[0]["services"], ["a", "b"])
            self.assertTrue(st.remove(TCP))
            self.assertFalse(st.remove(TCP))
            self.assertEqual([i["strategy"] for i in st.load()], [UDP])


if __name__ == "__main__":
    unittest.main()

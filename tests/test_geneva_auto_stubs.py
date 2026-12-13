"""
Ручная вычистка огарков имени (issue #503, путь B): предикат
core/geneva_auto.is_stub_host, Book.remove и действия менеджера
delete/delete_stubs — кнопки интерфейса: «Удалить» в меню строки
и «Вычистить кривые» над таблицей сервисов.
"""

import json
import unittest

from core import geneva_auto as ga
from tests.test_geneva_auto_manager import _Base

# Закреплённый сервис живёт только со стратегией: Book.from_dict
# считает pinned=True без strategy неотмеченным.
STRATEGY = "[UDP:dport:53]-tamper{DNS:qd:compress}-| \\/"


def stub(host, **kw):
    d = {"key": "web:" + host, "name": host, "host": host,
         "user_priority": "unimportant", "pinned": False}
    d.update(kw)
    return d


class TestStubPredicate(unittest.TestCase):
    def test_truncated_labels_are_stubs(self):
        for host in ("googl", "x.googl", "githu", "x.githu", "goog",
                     "r1---sn-abc.googl", "mediation.goog",
                     "x.googlevi", "X.GOOGl"):
            self.assertTrue(ga.is_stub_host(host), host)

    def test_real_names_are_not_stubs(self):
        for host in ("google.com", "www.google", "googlevideo.com",
                     "googleapis.com", "githubusercontent.com",
                     "dns.google.com", "c.you", "youtube.com",
                     "example.org", ""):
            self.assertFalse(ga.is_stub_host(host), host)

    def test_keep_list_protects_short_real_domains(self):
        self.assertFalse(ga.is_stub_host("pki.goog"))
        self.assertFalse(ga.is_stub_host("c.pki.goog"))


class TestBookRemove(unittest.TestCase):
    def test_remove_drops_service_and_is_idempotent(self):
        book = ga.Book([stub("a.example")], now=100.0)
        self.assertTrue(book.remove("web:a.example"))
        self.assertIsNone(book.find("web:a.example"))
        self.assertFalse(book.remove("web:a.example"))
        self.assertFalse(book.remove("web:missing"))


class TestDelete(_Base):
    """Ручная вычистка: delete (меню строки) и delete_stubs
    («Вычистить кривые»). Щит юзера: закреплённые и важные
    переживают массовую вычистку."""

    def _write(self, services):
        data = {"version": 1, "saved_at": 100.0, "services": services}
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(data, f)

    def _read(self):
        with open(self.path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _hosts(self, m):
        return sorted(s.host for s in m.book.services)

    def test_delete_single_service(self):
        self._write([stub("a.googl"), stub("ok.example")])
        m = self.manager()
        m.load()
        res = m.delete("web:ok.example")
        self.assertTrue(res["ok"])
        self.assertEqual(res["key"], "web:ok.example")
        self.assertEqual(self._hosts(m), ["a.googl"])
        self.assertTrue(any("удалён вручную" in j["text"]
                            for j in m.journal))
        self.assertEqual([s["host"] for s in self._read()["services"]],
                         ["a.googl"])

    def test_delete_unknown(self):
        self._write([])
        m = self.manager()
        m.load()
        res = m.delete("web:missing")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error_code"], "not_found")

    def test_delete_stubs_respects_guard(self):
        self._write([stub("a.googl"), stub("x.githu"),
                     stub("pinned.goog", pinned=True, strategy=STRATEGY),
                     stub("important.googl", user_priority="important"),
                     stub("ok.example")])
        m = self.manager()
        m.load()
        res = m.delete_stubs()
        self.assertTrue(res["ok"])
        self.assertEqual(res["removed"], 2)
        self.assertEqual(self._hosts(m),
                         ["important.googl", "ok.example", "pinned.goog"])
        self.assertTrue(any("вычищено огарков" in j["text"]
                            for j in m.journal))
        self.assertEqual(sorted(s["host"] for s in self._read()["services"]),
                         ["important.googl", "ok.example", "pinned.goog"])

    def test_delete_stubs_nothing_to_do(self):
        self._write([stub("ok.example")])
        m = self.manager()
        m.load()
        res = m.delete_stubs()
        self.assertEqual(res["removed"], 0)
        self.assertEqual(self._hosts(m), ["ok.example"])

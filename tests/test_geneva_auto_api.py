# tests/test_geneva_auto_api.py
"""
REST и MCP режима «Авто» geneva: формы ответов, коды HTTP, двухшаговое
включение через confirm_token.

Менеджер режима подменён фейком: здесь проверяется граница (маршруты,
инструменты, разрешения), а не цикл режима — его гоняет
test_geneva_auto_manager.
"""

import json
import unittest
from unittest import mock

from core import geneva_auto_manager as am
from core import shell_exec
from core.mcp import registry
from tests._wsgi_client import WSGIClient, build_test_app


class FakeAuto:
    def __init__(self):
        self.enabled = False
        self.running = False
        self.calls = []

    def status(self, all_services=False):
        self.calls.append(("status", all_services))
        return {"enabled": self.enabled, "running": self.running,
                "phase": "watching" if self.running else "off",
                "services": [{"key": "dns:93.184.216.53",
                              "status": "applied"}],
                "groups": [], "search": {}, "problems": [], "counts": {},
                "journal": [{"ts": 1, "text": "x"}] * 50}

    def workers_suggest(self):
        self.calls.append(("workers_suggest",))
        return {"ok": True, "workers": 4, "cpu": 4,
                "mem_available_mb": 205}

    def enable(self, confirm=False):
        self.calls.append(("enable", confirm))
        if not confirm:
            return {"ok": False, "error_code": "need_confirm",
                    "need_confirm": ["engine"], "error": "переключится"}
        self.enabled = self.running = True
        return {"ok": True, "enabled": True}

    def disable(self, reason=""):
        self.calls.append(("disable", reason))
        self.enabled = self.running = False
        return {"ok": True, "enabled": False}

    def _act(self, name, key, *rest):
        self.calls.append((name, key) + rest)
        if key != "dns:93.184.216.53":
            return {"ok": False, "error_code": "not_found",
                    "error": "сервиса нет"}
        return {"ok": True, "key": key}

    def check_now(self, key):
        return self._act("check_now", key)

    def set_priority(self, key, value):
        if value not in ("important", "default", "unimportant"):
            return {"ok": False, "error_code": "bad_value", "error": "x"}
        return self._act("priority", key, value)

    def pin(self, key, pinned=True):
        return self._act("pin", key, pinned)

    def try_strategy(self, key, strategy):
        return self._act("try", key, strategy)

    def no_search_for(self, key):
        return self._act("no_search", key)

    def lists_view(self):
        self.calls.append(("lists_view",))
        return {"ok": True, "important": [], "exclude": []}

    def update_lists(self, values):
        self.calls.append(("update_lists", values))
        if "*" in "".join(values.get("exclude") or []):
            return {"ok": False, "error_code": "bad_value", "error": "x"}
        return {"ok": True}

    def reset(self, key):
        self.calls.append(("reset", key))
        if key != "dns:93.184.216.53":
            return {"ok": False, "error_code": "not_found",
                    "error": "сервиса нет"}
        return {"ok": True, "key": key}

    def delete(self, key):
        return self._act("delete", key)

    def delete_stubs(self):
        self.calls.append(("delete_stubs",))
        return {"ok": True, "removed": 2}


class _Base(unittest.TestCase):
    def setUp(self):
        self.auto = FakeAuto()
        p = mock.patch.object(am, "get_geneva_auto_manager",
                              return_value=self.auto)
        p.start()
        self.addCleanup(p.stop)


class TestRest(_Base):

    @classmethod
    def setUpClass(cls):
        cls.client = WSGIClient(build_test_app())

    def test_status(self):
        data = self.client.get_json("/api/geneva/auto")
        self.assertTrue(data["ok"])
        self.assertEqual(data["services"][0]["key"], "dns:93.184.216.53")
        self.client.get_json("/api/geneva/auto?all=1")
        self.assertEqual(self.auto.calls[-1], ("status", True))

    def test_enable_needs_confirm_then_enables(self):
        status, body = self.client._call(
            "POST", "/api/geneva/auto/enable", body=b"{}",
            content_type="application/json")
        self.assertTrue(status.startswith("409"), status)
        self.assertEqual(json.loads(body)["error_code"], "need_confirm")
        status, body = self.client._call(
            "POST", "/api/geneva/auto/enable",
            body=json.dumps({"confirm": True}).encode(),
            content_type="application/json")
        self.assertTrue(status.startswith("200"), status)
        self.assertEqual(self.auto.calls[-1], ("enable", True))

    def test_confirm_must_be_true_literal(self):
        self.client._call("POST", "/api/geneva/auto/enable",
                          body=json.dumps({"confirm": "yes"}).encode(),
                          content_type="application/json")
        self.assertEqual(self.auto.calls[-1], ("enable", False))

    def test_found(self):
        self.auto.found = lambda: {"ok": True, "items": [
            {"strategy": "S", "services": [{"name": "youtube.com"}]}],
            "working": "", "auto_enabled": True}
        data = self.client.get_json("/api/geneva/found")
        self.assertTrue(data["ok"])
        self.assertEqual(data["items"][0]["services"][0]["name"],
                         "youtube.com")

    def test_found_export_import_forget(self):
        self.auto.export_found = lambda: {"format": "zapret-gui/geneva-strategies",
                                          "version": 1, "items": []}
        got = []
        self.auto.import_strategies = lambda data: (
            got.append(data), {"ok": True, "accepted": 1, "added": 1})[1]
        self.auto.remove_imported = lambda st: (
            {"ok": True} if st == "S" else
            {"ok": False, "error_code": "not_found", "error": "нет"})
        status, body = self.client._call("GET", "/api/geneva/found/export")
        self.assertTrue(status.startswith("200"), status)
        self.assertEqual(json.loads(body)["format"],
                         "zapret-gui/geneva-strategies")
        self.assertTrue(self.client.post_json(
            "/api/geneva/found/import", {"data": "A\nB"})["ok"])
        self.assertEqual(got[-1], "A\nB")
        self.assertTrue(self.client.post_json(
            "/api/geneva/found/forget", {"strategy": "S"})["ok"])
        status, _ = self.client._call(
            "POST", "/api/geneva/found/forget",
            body=json.dumps({"strategy": "Z"}).encode(),
            content_type="application/json")
        self.assertTrue(status.startswith("404"), status)

    def test_settings_route(self):
        self.auto.update_settings = lambda v: (
            {"ok": True, "workers": v["workers"], "max_groups": 4}
            if v.get("workers") == 6 else
            {"ok": False, "error_code": "bad_value", "error": "x"})
        self.assertEqual(self.client.post_json(
            "/api/geneva/auto/settings", {"workers": 6})["workers"], 6)
        status, _ = self.client._call(
            "POST", "/api/geneva/auto/settings",
            body=json.dumps({"workers": 99}).encode(),
            content_type="application/json")
        self.assertTrue(status.startswith("400"), status)

    def test_workers_suggest_route(self):
        data = self.client.get_json("/api/geneva/auto/workers-suggest")
        self.assertTrue(data["ok"])
        self.assertEqual(data["workers"], 4)
        self.assertEqual(self.auto.calls[-1], ("workers_suggest",))

    def test_service_actions_and_lists(self):
        key = "dns:93.184.216.53"
        for path, body, call in (
                ("check-now", {"key": key}, ("check_now", key)),
                ("priority", {"key": key, "value": "important"},
                 ("priority", key, "important")),
                ("pin", {"key": key, "pinned": False}, ("pin", key, False)),
                ("try", {"key": key, "strategy": "S"}, ("try", key, "S")),
                ("no-search", {"key": key}, ("no_search", key))):
            self.assertTrue(self.client.post_json(
                "/api/geneva/auto/" + path, body)["ok"], path)
            self.assertEqual(self.auto.calls[-1], call)
        for body, code in (({"key": "x"}, "404"), ({}, "400"),
                           ({"key": key, "value": "?"}, "400")):
            status, _ = self.client._call(
                "POST", "/api/geneva/auto/priority",
                body=json.dumps(body).encode(),
                content_type="application/json")
            self.assertTrue(status.startswith(code), (body, status))
        for bad in ("false", 0, None):      # снять — только false
            status, _ = self.client._call(
                "POST", "/api/geneva/auto/pin",
                body=json.dumps({"key": key, "pinned": bad}).encode(),
                content_type="application/json")
            self.assertTrue(status.startswith("400"), (bad, status))
        self.assertTrue(self.client.get_json("/api/geneva/auto/lists")["ok"])
        self.assertTrue(self.client.post_json(
            "/api/geneva/auto/lists", {"important": ["AS12389"]})["ok"])
        status, _ = self.client._call(
            "POST", "/api/geneva/auto/lists",
            body=json.dumps({"exclude": ["*x*"]}).encode(),
            content_type="application/json")
        self.assertTrue(status.startswith("400"), status)

    def test_disable_and_reset(self):
        self.assertTrue(self.client.post_json("/api/geneva/auto/disable",
                                              {})["ok"])
        self.assertEqual(self.auto.calls[-1][0], "disable")
        ok = self.client.post_json("/api/geneva/auto/reset",
                                   {"key": "dns:93.184.216.53"})
        self.assertTrue(ok["ok"])
        status, _ = self.client._call(
            "POST", "/api/geneva/auto/reset",
            body=json.dumps({"key": "dns:1.1.1.1"}).encode(),
            content_type="application/json")
        self.assertTrue(status.startswith("404"), status)
        status, _ = self.client._call(
            "POST", "/api/geneva/auto/reset", body=b"{}",
            content_type="application/json")
        self.assertTrue(status.startswith("400"), status)

    def test_delete_and_delete_stubs(self):
        ok = self.client.post_json("/api/geneva/auto/delete",
                                   {"key": "dns:93.184.216.53"})
        self.assertTrue(ok["ok"])
        self.assertEqual(self.auto.calls[-1], ("delete", "dns:93.184.216.53"))
        status, _ = self.client._call(
            "POST", "/api/geneva/auto/delete",
            body=json.dumps({"key": "web:nope"}).encode(),
            content_type="application/json")
        self.assertTrue(status.startswith("404"), status)
        status, _ = self.client._call(
            "POST", "/api/geneva/auto/delete", body=b"{}",
            content_type="application/json")
        self.assertTrue(status.startswith("400"), status)
        ok = self.client.post_json("/api/geneva/auto/delete-stubs", {})
        self.assertEqual(ok["removed"], 2)
        self.assertEqual(self.auto.calls[-1], ("delete_stubs",))


class TestMcp(_Base):
    CONTROL = {"control": True}

    def setUp(self):
        super().setUp()
        registry.load_tools()

    def data(self, name, args=None, perms=None):
        return registry.call(name, args or {},
                             self.CONTROL if perms is None else perms)[
            "structuredContent"]

    def test_status_is_read_only(self):
        st = self.data("geneva_auto_status", {}, perms={})
        self.assertTrue(st["ok"])
        self.assertEqual(len(st["journal"]), 30)
        self.assertIn("hint", st)                     # выключен
        # сервисы — окном в общей форме, а не всем списком
        self.assertEqual(st["total"], 1)
        self.assertEqual(st["items"][0]["service"], "dns:93.184.216.53")
        self.assertEqual(st["count"], 1)
        self.data("geneva_auto_status", {"all": True}, perms={})
        self.assertEqual(self.auto.calls[-1], ("status", True))

    def test_status_fits_the_response_limit(self):
        """Много сервисов не обрезают ответ целиком (реестр заменил бы
        его на «слишком много» и модель получила бы пустоту)."""
        many = [{"key": "web:s%d.example" % i, "name": "s%d.example" % i,
                 "status": "blocked", "why": "соединение есть, данных нет",
                 "addresses": [{"ip": "10.0.0.%d" % (i % 250), "seen": 1}],
                 "strategy": "[TCP:flags:PA]-fragment{tcp:34:True:17}-| \\/",
                 "ports": [443], "status_text": "ищу обход"}
                for i in range(200)]
        self.auto.status = lambda all_services=False: {
            "enabled": True, "running": True, "phase": "watching",
            "services": many, "groups": [], "search": {}, "problems": [],
            "counts": {}, "total": len(many),
            "journal": [{"ts": 1, "text": "x" * 80}] * 50}
        st = self.data("geneva_auto_status", {"limit": 100}, perms={})
        self.assertEqual(st["total"], 200)
        self.assertLess(st["count"], 100)             # окно ужали
        self.assertTrue(st.get("shrunk_to_fit"))
        self.assertLess(len(json.dumps(st, ensure_ascii=False)),
                        32 * 1024)
        # ключ сервиса не маскируется: по нему вызывают pin/reset
        self.assertEqual(st["items"][0]["service"], "web:s0.example")
        second = self.data("geneva_auto_status",
                           {"limit": 100, "offset": st["count"]}, perms={})
        self.assertNotEqual(second["items"][0]["service"],
                            st["items"][0]["service"])

    def test_enable_two_steps(self):
        with mock.patch("core.bypass_engine.is_geneva_active",
                        return_value=False):
            first = self.data("geneva_auto_enable")
        self.assertFalse(first["ok"])
        self.assertTrue(first["need_confirm"])
        self.assertIn("nfqws2", first["consequences"])
        self.assertFalse(self.auto.enabled)
        token = first["confirm_token"]
        second = self.data("geneva_auto_enable", {"confirm_token": token})
        self.assertTrue(second["ok"], second)
        self.assertEqual(second["reverse"], "geneva_auto_disable")
        self.assertTrue(self.auto.enabled)
        # токен одноразовый
        again = self.data("geneva_auto_enable", {"confirm_token": token})
        self.assertFalse(again["ok"])

    def test_confirm_via_shell_confirm_path(self):
        first = self.data("geneva_auto_enable")
        record, refusal = shell_exec.take_confirm(first["confirm_token"])
        self.assertIsNone(refusal)
        self.assertEqual(record["scope"], "control")
        res = shell_exec.run_confirmed(record)
        self.assertTrue(res["ok"])
        self.assertTrue(self.auto.enabled)

    def test_foreign_token_refused(self):
        other = shell_exec.pending_confirm("reboot", "reboot", "x",
                                           scope="dangerous")
        res = self.data("geneva_auto_enable",
                        {"confirm_token": other["confirm_token"]})
        self.assertFalse(res["ok"])
        self.assertFalse(self.auto.enabled)

    def test_control_required(self):
        res = registry.call("geneva_auto_enable", {}, {})
        self.assertTrue(res.get("isError"))
        res = registry.call("geneva_auto_disable", {}, {})
        self.assertTrue(res.get("isError"))

    def test_disable_and_reset(self):
        self.auto.enabled = self.auto.running = True
        res = self.data("geneva_auto_disable")
        self.assertTrue(res["ok"])
        self.assertEqual(res["reverse"], "geneva_auto_enable")
        self.assertFalse(self.auto.enabled)
        res = self.data("geneva_auto_reset", {"key": "dns:93.184.216.53"})
        self.assertTrue(res["ok"])

    def test_service_tools(self):
        key = "dns:93.184.216.53"
        self.assertTrue(self.data("geneva_auto_check_now", {"key": key})["ok"])
        self.assertTrue(self.data("geneva_auto_priority",
                                  {"key": key, "value": "unimportant"})["ok"])
        res = self.data("geneva_auto_pin", {"key": key})
        self.assertEqual(res["reverse"], "geneva_auto_pin pinned=false")
        self.assertTrue(self.data("geneva_auto_lists")["ok"])
        self.assertEqual(self.auto.calls[-1], ("lists_view",))
        self.data("geneva_auto_lists", {"by_name": False})
        self.assertEqual(self.auto.calls[-1],
                         ("update_lists", {"by_name": False}))
        self.assertTrue(registry.call("geneva_auto_pin", {"key": key},
                                      {}).get("isError"))
        self.assertTrue(registry.call("geneva_auto_lists", {},
                                      {}).get("isError"))

    def test_already_running(self):
        self.auto.running = True
        res = self.data("geneva_auto_enable")
        self.assertTrue(res["already"])


if __name__ == "__main__":
    unittest.main()

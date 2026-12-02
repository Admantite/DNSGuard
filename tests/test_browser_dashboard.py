"""Dashboard tests for Browser Protection, the old-config migration and the settings.

The Edge launcher here is pretend (it records what it is asked to do); the proxy and
the DNS server are real, and "browser lookups" are real DNS packets sent through
the proxy's resolver, which labels them as coming from the browser.
"""

import json
import socket
import subprocess
import unittest

from helpers import DNSGuardTestCase, free_port
from test_edge_launcher import FakeProcess

from dnsguard import config
from dnsguard.browser_proxy import BrowserProxy, DNSGuardResolver
from dnsguard.dns_server import new_check_name
from dnsguard.edge_launcher import EdgeLauncher
from dnsguard.legacy_check import LOCAL_DNS, LegacyDNS
from dnsguard.web import create_app

BASE_URL = "http://127.0.0.1:8080"


class BrowserPanelCase(DNSGuardTestCase):
    edge_found = True

    def setUp(self):
        super().setUp()
        self.settings_path = self.folder / "config.json"
        config.write_json(self.settings_path, self.settings)
        self.resolver = DNSGuardResolver(self.server, self.log)
        self.proxy = BrowserProxy(self.resolver, self.settings["proxy_port"])
        self.addCleanup(self.proxy.stop)
        self.starts, self.closed = [], []

        def popen(command, **options):
            self.starts.append(command)
            return FakeProcess()

        self.launcher = EdgeLauncher(
            self.folder / "profile", self.proxy.port, 8080,
            finder=(lambda: self.folder / "msedge.exe") if self.edge_found else (lambda: None),
            popen=popen, close_windows=lambda pid: self.closed.append(pid))
        self.legacy = LegacyDNS()
        self.app = create_app(self.settings_path, self.store, self.log, self.server, 8080,
                              self.proxy, self.launcher, self.legacy)
        self.client = self.app.test_client()
        self.headers = {"X-DNSGuard-Token": self.app.config["API_TOKEN"]}

    def get(self, url):
        return self.client.get(url, base_url=BASE_URL)

    def post(self, url, payload=None, **options):
        options.setdefault("headers", self.headers)
        options["json"] = payload
        return self.client.post(url, base_url=BASE_URL, **options)

    def status(self):
        return self.get("/api/status").get_json()

    def start_dnsguard(self):
        self.assertEqual(self.post("/api/server/start").status_code, 200)

    def browser_lookup(self, name):
        """What the proxy does for a browser: a real DNS question, labelled 'browser'."""
        self.resolver.resolve(name)


class ThreeSeparateFacts(BrowserPanelCase):
    def test_nothing_is_claimed_before_it_is_true(self):
        data = self.status()
        self.assertTrue(data["server"]["running"])           # the fixture started DNS
        self.assertFalse(data["proxy"]["running"])
        self.assertFalse(data["browser"]["launched"])
        self.assertFalse(data["browser"]["verified"])
        self.assertTrue(data["browser"]["found"])

    def test_start_and_stop_control_the_proxy_too(self):
        self.start_dnsguard()
        self.assertTrue(self.status()["proxy"]["running"])
        self.post("/api/server/stop")
        data = self.status()
        self.assertFalse(data["proxy"]["running"])
        self.assertFalse(data["server"]["running"])

    def test_launch_needs_dnsguard_running(self):
        self.post("/api/server/stop")
        reply = self.post("/api/browser/launch")
        self.assertEqual(reply.status_code, 409)
        self.assertIn("not fully running", reply.get_json()["error"])
        self.assertEqual(self.starts, [])

    def test_launched_is_not_verified(self):
        self.start_dnsguard()
        reply = self.post("/api/browser/launch")
        self.assertEqual(reply.status_code, 200)
        browser = self.status()["browser"]
        self.assertTrue(self.status()["proxy"]["running"])
        self.assertTrue(browser["launched"])
        self.assertFalse(browser["verified"])                # a process started: that proves nothing
        self.assertTrue(browser["checking"])

    def test_only_a_browser_lookup_of_the_exact_check_name_verifies(self):
        self.start_dnsguard()
        self.post("/api/browser/launch")
        name = re_name(self.starts[0][-1])
        self.ask(name)                                       # a plain DNS client: not the browser
        self.assertFalse(self.status()["browser"]["verified"])
        self.browser_lookup(new_check_name())                # the browser, but another name
        self.assertFalse(self.status()["browser"]["verified"])
        self.browser_lookup(name)                            # the right name, from the proxy
        browser = self.status()["browser"]
        self.assertTrue(browser["verified"])
        self.assertTrue(browser["verified_at"])
        self.assertFalse(browser["checking"])
        self.assertTrue(self.get(f"/api/browser/check?name={name}").get_json()["seen"])

    def test_verified_goes_away_when_the_proxy_stops_or_the_browser_closes(self):
        self.start_dnsguard()
        self.post("/api/browser/launch")
        self.browser_lookup(re_name(self.starts[0][-1]))
        self.assertTrue(self.status()["browser"]["verified"])
        self.proxy.stop()
        self.assertFalse(self.status()["browser"]["verified"])
        self.proxy.start()
        self.assertTrue(self.status()["browser"]["verified"])
        self.assertTrue(self.post("/api/browser/close").get_json()["closed"])
        browser = self.status()["browser"]
        self.assertFalse(browser["launched"])
        self.assertFalse(browser["verified"])

    def test_verify_connection_opens_a_new_check_tab_and_resets_the_result(self):
        self.start_dnsguard()
        self.post("/api/browser/launch")
        self.browser_lookup(re_name(self.starts[0][-1]))
        self.assertTrue(self.status()["browser"]["verified"])
        reply = self.post("/api/browser/verify")
        self.assertEqual(reply.status_code, 200)
        self.assertEqual(len(self.starts), 2)
        self.assertFalse(self.status()["browser"]["verified"])        # until the NEW name arrives
        self.browser_lookup(re_name(self.starts[1][-1]))
        self.assertTrue(self.status()["browser"]["verified"])

    def test_verify_needs_an_open_browser(self):
        self.start_dnsguard()
        reply = self.post("/api/browser/verify")
        self.assertEqual(reply.status_code, 409)
        self.assertIn("not open", reply.get_json()["error"])

    def test_close_when_nothing_is_open(self):
        data = self.post("/api/browser/close").get_json()
        self.assertFalse(data["closed"])
        self.assertEqual(self.closed, [])


class NoEdge(BrowserPanelCase):
    edge_found = False

    def test_launch_reports_that_edge_is_missing(self):
        self.start_dnsguard()
        reply = self.post("/api/browser/launch")
        self.assertEqual(reply.status_code, 409)
        self.assertIn("not found", reply.get_json()["error"])
        self.assertFalse(self.status()["browser"]["found"])
        self.assertFalse(self.status()["browser"]["checking"])


class ProtectedActions(BrowserPanelCase):
    ACTIONS = ("/api/browser/launch", "/api/browser/verify", "/api/browser/close",
               "/api/legacy/check")

    def test_actions_need_the_secret_token(self):
        self.start_dnsguard()
        for url in self.ACTIONS:
            with self.subTest(url=url):
                self.assertEqual(self.post(url, headers={}).status_code, 403)
                self.assertEqual(self.post(url, headers={"X-DNSGuard-Token": "wrong"}).status_code, 403)
        self.assertEqual(self.starts, [])

    def test_actions_from_another_website_are_refused(self):
        self.start_dnsguard()
        headers = {**self.headers, "Origin": "http://evil.example"}
        for url in self.ACTIONS:
            with self.subTest(url=url):
                self.assertEqual(self.post(url, headers=headers).status_code, 403)
        self.assertEqual(self.starts, [])

    def test_wrong_host_header_is_refused(self):
        reply = self.client.post("/api/browser/launch", base_url="http://evil.example:8080",
                                 headers=self.headers)
        self.assertEqual(reply.status_code, 403)

    def test_actions_cannot_be_triggered_with_get(self):
        for url in self.ACTIONS:
            with self.subTest(url=url):
                self.assertEqual(self.get(url).status_code, 405)

    def test_the_request_body_cannot_change_what_is_started(self):
        self.start_dnsguard()
        self.post("/api/browser/launch", {"exe": "cmd.exe", "args": ["/c", "calc"],
                                          "url": "http://evil.example/", "proxy": "x"})
        command = self.starts[0]
        self.assertEqual(command[0], str(self.folder / "msedge.exe"))
        self.assertNotIn("evil.example", " ".join(command))
        self.assertNotIn("calc", command)
        self.assertEqual(len(command), 8)   # the program, six options, one dashboard page

    def test_start_page_and_check_validate_the_name(self):
        good = new_check_name()
        page = self.get(f"/browser-start?name={good}")
        self.assertEqual(page.status_code, 200)
        self.assertIn(good, page.get_data(as_text=True))
        self.assertIn("img-src 'self' data: http://*.verify.dnsguard.test",
                      page.headers["Content-Security-Policy"])
        for bad in ("", "example.com", good + "x", "<script>", "../x"):
            with self.subTest(name=bad):
                self.assertEqual(self.get(f"/browser-start?name={bad}").status_code, 400)
                self.assertEqual(self.get(f"/api/browser/check?name={bad}").status_code, 400)


class OldWindowsSetting(BrowserPanelCase):
    def test_warning_appears_only_when_the_read_only_check_says_so(self):
        self.assertFalse(self.status()["legacy"]["detected"])
        self.legacy.probe = lambda: True
        self.legacy.note = "Your config used the old system-wide Protection Mode, which has been retired."
        self.assertTrue(self.post("/api/legacy/check").get_json()["detected"])
        legacy = self.status()["legacy"]
        self.assertTrue(legacy["detected"])
        self.assertIn("retired", legacy["note"])
        self.legacy.probe = lambda: False
        self.assertFalse(self.post("/api/legacy/check").get_json()["detected"])
        self.assertFalse(self.status()["legacy"]["detected"])

    def test_the_local_dns_pattern(self):
        for text in ("DNS Servers . . . : 127.0.0.1", "   ::1", "DNS: ::1%1", "127.0.0.1\n"):
            self.assertTrue(LOCAL_DNS.search(text), text)
        for text in ("fe80::1%12", "127.0.0.10", "10.127.0.0.1", "2001:db8::1", "192.168.1.1",
                     "11.0.0.127"):
            self.assertFalse(LOCAL_DNS.search(text), text)


class Settings(BrowserPanelCase):
    def test_old_mode_setting_is_not_accepted_any_more(self):
        reply = self.post("/api/settings", {"mode": "protection"})
        self.assertEqual(reply.status_code, 400)
        self.assertIn("Unknown setting", reply.get_json()["error"])

    def test_port_53_is_not_accepted(self):
        for name in ("dns_port", "proxy_port"):
            with self.subTest(name=name):
                self.assertEqual(self.post("/api/settings", {name: 53}).status_code, 400)

    def test_ports_must_differ_from_each_other_and_the_dashboard(self):
        self.assertEqual(self.post("/api/settings", {"proxy_port": 8080}).status_code, 400)
        self.assertEqual(self.post("/api/settings", {"dns_port": 8080}).status_code, 400)
        same = self.server.settings["dns_port"]
        self.assertEqual(self.post("/api/settings", {"proxy_port": same}).status_code, 400)

    def test_changing_the_proxy_port_restarts_the_proxy_and_updates_the_launcher(self):
        self.start_dnsguard()
        new_port = free_port()
        reply = self.post("/api/settings", {"proxy_port": new_port})
        self.assertEqual(reply.status_code, 200)
        self.assertTrue(reply.get_json()["restarted"])
        self.assertEqual(self.proxy.port, new_port)
        self.assertEqual(self.launcher.proxy_port, new_port)
        self.assertEqual(self.status()["proxy"], {"running": True, "address": "127.0.0.1",
                                                  "port": new_port, "error": "", "active": 0})
        self.assertEqual(json.loads(self.settings_path.read_text())["proxy_port"], new_port)
        with socket.create_connection(("127.0.0.1", new_port), timeout=3):
            pass

    def test_a_busy_new_proxy_port_keeps_the_old_one_working(self):
        self.start_dnsguard()
        old_port = self.proxy.port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as other:
            other.bind(("127.0.0.1", 0))
            other.listen()
            busy = other.getsockname()[1]
            reply = self.post("/api/settings", {"proxy_port": busy})
        self.assertEqual(reply.status_code, 409)
        self.assertIn("old settings were kept", reply.get_json()["error"])
        self.assertEqual(self.proxy.port, old_port)
        self.assertTrue(self.status()["proxy"]["running"])
        self.assertTrue(self.status()["server"]["running"])


class TestDomainOrigin(BrowserPanelCase):
    def test_dashboard_test_queries_are_labelled_and_visible_in_the_history(self):
        reply = self.post("/api/test", {"domain": "example.com", "type": "A", "protocol": "UDP"})
        self.assertEqual(reply.status_code, 200)
        rows = self.get("/api/history?search=example.com").get_json()["rows"]
        self.assertEqual([row["origin"] for row in rows], ["dashboard"])
        self.ask("example.com")                                # no label: some other client
        self.browser_lookup("other.example.com")
        origins = {row["domain"]: row["origin"]
                   for row in self.get("/api/history").get_json()["rows"]}
        self.assertEqual(origins["other.example.com"], "browser")


class OldDatabaseAndConfigFiles(unittest.TestCase):
    def test_an_old_history_file_gets_the_new_column_and_keeps_its_rows(self):
        import sqlite3
        import tempfile
        from pathlib import Path

        from dnsguard.database import QueryLog
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            path = Path(folder) / "queries.db"
            db = sqlite3.connect(path)
            db.executescript("""CREATE TABLE queries (id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL, client_ip TEXT NOT NULL, client_port INTEGER NOT NULL,
                query_id INTEGER NOT NULL, protocol TEXT NOT NULL, domain TEXT NOT NULL,
                qtype TEXT NOT NULL, status TEXT NOT NULL, rcode TEXT NOT NULL,
                source TEXT NOT NULL, reason TEXT NOT NULL, response_ms REAL NOT NULL);
                INSERT INTO queries VALUES (1,'2025-01-01 00:00:00.000','127.0.0.1',1,1,'UDP',
                'old.example.com','A','allowed','NOERROR','Upstream resolver','x',1.5);
                INSERT INTO queries VALUES (2,'2025-01-01 00:00:01.000','127.0.0.1',1,2,'UDP',
                'x.verify.dnsguard.test','A','allowed','NOERROR','Protection check','x',1.5);""")
            db.commit()
            db.close()
            log = QueryLog(path)
            total, rows = log.history()
            self.assertEqual((total, rows[0]["domain"], rows[0]["origin"]),
                             (1, "old.example.com", ""))      # the old check row stays hidden
            self.assertEqual(log.stats()["total"], 1)
            QueryLog(path)                                     # opening twice is harmless

    def test_old_config_migration(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            path = Path(folder) / "config.json"
            self.assertEqual(config.migrate_old_config(path), "")           # no file
            path.write_text(json.dumps({"dns_port": 53535}))
            self.assertEqual(config.migrate_old_config(path), "")           # nothing to do
            self.assertFalse(path.with_name("config.json.old").exists())

            path.write_text(json.dumps({"mode": "test", "dns_port": 40000}))
            note = config.migrate_old_config(path)
            self.assertIn("config.json.old", note)
            self.assertNotIn("retired", note)
            self.assertEqual(json.loads(path.read_text()), {"dns_port": 40000})

            copy = path.with_name("config.json.old")
            first_copy = copy.read_text()
            path.write_text(json.dumps({"mode": "protection", "dns_port": 40001}))
            note = config.migrate_old_config(path)
            self.assertIn("retired", note)
            self.assertEqual(copy.read_text(), first_copy)                  # never overwritten
            self.assertEqual(config.load(path)["dns_port"], 40001)
            self.assertEqual(config.load(path)["proxy_port"], 1080)

            path.write_text("{ this is not json")
            self.assertEqual(config.migrate_old_config(path), "")           # load() reports it
            with self.assertRaises(config.ConfigError):
                config.load(path)

    def test_unknown_and_bad_settings_still_fail_safely(self):
        for bad in ({"proxy_port": "1080"}, {"proxy_port": True}, {"proxy_port": 0},
                    {"listen_address": "0.0.0.0"}, {"colour": "red"}):
            with self.subTest(bad=bad):
                with self.assertRaises(config.ConfigError):
                    config.validate(bad)
        self.assertEqual(config.validate({})["proxy_port"], 1080)


def re_name(url):
    """The check name inside the start page address that was given to Edge."""
    return url.split("name=")[1]


if __name__ == "__main__":
    unittest.main()

"""Dashboard (Flask) tests, plus tests that run the real app.py program."""

import io
import json
import re
import socket
import subprocess
import sys
import time
import unittest
import urllib.error
import urllib.request

from helpers import FAKE_IPV4, DNSGuardTestCase, free_port

from dnslib import DNSRecord

from dnsguard import dns_client
from dnsguard.dns_server import OFFLINE_DOMAIN
from dnsguard.web import BASE_DIR, create_app

BASE_URL = "http://127.0.0.1:8080"


class Dashboard(DNSGuardTestCase):
    def setUp(self):
        super().setUp()
        self.settings_path = self.folder / "config.json"
        self.app = create_app(self.settings_path, self.store, self.log, self.server)
        self.client = self.app.test_client()
        self.headers = {"X-DNSGuard-Token": self.app.config["API_TOKEN"]}

    def get(self, url):
        return self.client.get(url, base_url=BASE_URL)

    def post(self, url, payload=None, **options):
        options.setdefault("headers", self.headers)
        if "data" not in options:
            options["json"] = payload
        return self.client.post(url, base_url=BASE_URL, **options)

    def delete(self, url, data=None):
        return self.client.delete(url, base_url=BASE_URL, json=data, headers=self.headers)

    def test_page_has_the_four_sections_and_buttons(self):
        response = self.get("/")
        page = response.get_data(as_text=True)
        for text in ('id="dashboard"', 'id="lists"', 'id="history"', 'id="settings"',
                     "Start DNSGuard", "Stop DNSGuard", "Test Domain", "OFFLINE TEST",
                     "Launch DNSGuard Edge", "Verify Connection", "Close Protected Browser"):
            self.assertIn(text, page)
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        for asset in ("/static/app.js", "/static/style.css"):
            with self.get(asset) as reply:
                self.assertEqual(reply.status_code, 200)

    def test_script_never_uses_innerhtml(self):
        script = (BASE_DIR / "static" / "app.js").read_text(encoding="utf-8")
        code = re.sub(r"//.*", "", script)
        for unsafe in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                       "eval("):
            self.assertNotIn(unsafe, code)

    def test_every_element_id_used_by_the_script_exists(self):
        script = (BASE_DIR / "static" / "app.js").read_text(encoding="utf-8")
        page = self.get("/").get_data(as_text=True)
        for element_id in set(re.findall(r'\$\("([a-z0-9-]+)"\)', script)):
            self.assertIn(f'id="{element_id}"', page)

    def test_demonstration_flow_through_the_dashboard(self):
        def test():
            return self.post("/api/test", {"domain": "Example.com.", "type": "A",
                                           "protocol": "UDP"}).get_json()
        first = test()
        self.assertEqual((first["status"], first["rcode"]), ("allowed", "NOERROR"))
        self.assertEqual(first["answers"][0]["data"], FAKE_IPV4)
        self.post("/api/lists/blacklist", {"domain": "example.com", "subdomains": True})
        second = test()
        self.assertEqual((second["status"], second["rcode"], second["answers"]),
                         ("blocked", "NXDOMAIN", []))
        self.post("/api/lists/whitelist", {"domain": "example.com", "subdomains": False})
        third = test()
        self.assertEqual((third["status"], third["rcode"]), ("allowed", "NOERROR"))
        status = self.get("/api/status").get_json()
        self.assertEqual([status["stats"][k] for k in ("total", "allowed", "blocked")],
                         [3, 2, 1])
        history = self.get("/api/history?status=blocked").get_json()
        self.assertEqual((history["total"], history["rows"][0]["rcode"]), (1, "NXDOMAIN"))

    def test_test_button_sends_a_real_packet_through_the_socket(self):
        received = []
        original = self.server.handle_query

        def spy(data, client, protocol):
            received.append((DNSRecord.parse(data).q.qname, client[0], protocol))
            return original(data, client, protocol)

        self.server.handle_query = spy
        for protocol in ("UDP", "TCP"):
            result = self.post("/api/test", {"domain": OFFLINE_DOMAIN,
                                             "protocol": protocol}).get_json()
            self.assertTrue(result["offline"])
            self.assertEqual(result["protocol"], protocol)
        self.assertEqual([item[2] for item in received], ["UDP", "TCP"])

    def test_test_button_reports_failures_and_retries(self):
        self.upstream.mode = "silent"
        result = self.post("/api/test", {"domain": "example.com"}).get_json()
        self.assertEqual((result["status"], result["rcode"]), ("failed", "SERVFAIL"))
        self.upstream.mode = "truncate"
        result = self.post("/api/test", {"domain": "big.example", "type": "TXT"}).get_json()
        self.assertEqual((result["status"], result["protocol"], result["retried_over_tcp"]),
                         ("allowed", "TCP", True))

    def test_stop_and_start_buttons(self):
        self.server.settings["dns_port"] = self.server.port
        self.assertFalse(self.post("/api/server/stop").get_json()["server"]["running"])
        stopped = self.post("/api/test", {"domain": "example.com"})
        self.assertEqual(stopped.status_code, 400)
        self.assertIn("stopped", stopped.get_json()["error"])
        self.assertTrue(self.post("/api/server/start").get_json()["server"]["running"])
        self.assertEqual(self.post("/api/server/explode").status_code, 404)

    def test_list_management_and_domain_search(self):
        added = self.post("/api/lists/blacklist", {"domain": "Bad.Example.", "subdomains": True})
        self.assertEqual(added.get_json()["domain"], "bad.example")
        found = self.get("/api/check?domain=www.bad.example").get_json()
        self.assertTrue(found["blocked"])
        self.assertIn("bad.example", found["reason"])
        self.assertEqual(len(self.get("/api/lists").get_json()["blacklist"]), 1)
        self.assertEqual(self.delete("/api/lists/blacklist",
                                     {"domain": "bad.example"}).status_code, 200)
        self.assertEqual(self.get("/api/lists").get_json()["blacklist"], [])
        for bad in ({"domain": "<img src=x onerror=alert(1)>"}, {"domain": ""}, {},
                    {"domain": "a.example", "subdomains": "yes"}):
            self.assertEqual(self.post("/api/lists/blacklist", bad).status_code, 400)
        self.assertEqual(self.post("/api/lists/blacklist", data="not json").status_code, 400)

    def upload(self, content, filename="list.txt", **fields):
        return self.post("/api/import", data={"file": (io.BytesIO(content), filename), **fields},
                         content_type="multipart/form-data")

    def test_import_through_dashboard(self):
        result = self.upload(b"0.0.0.0 ads.test\n", name="Mine", source_note="me",
                             subdomains="true").get_json()
        self.assertEqual((result["count"], result["name"]), (1, "Mine"))
        self.assertNotIn("domains", result)
        self.assertTrue(self.store.check("x.ads.test")["blocked"])
        self.assertEqual(self.delete(f"/api/import/{result['id']}").status_code, 200)
        self.assertEqual(self.upload(b"a.test", "virus.exe").status_code, 400)
        self.assertEqual(self.upload(b"\x00\x01", "x.txt").status_code, 400)
        self.assertEqual(self.upload(b"a" * (6 * 1024 * 1024), "x.txt").status_code, 413)

    def test_settings(self):
        saved = self.post("/api/settings", {"upstream_timeout": 2, "dns_port": 53999})
        if saved.status_code == 409:                  # port happened to be busy
            self.skipTest("test port 53999 is busy on this computer")
        self.assertTrue(saved.get_json()["restarted"])
        self.assertEqual(self.server.port, 53999)
        self.assertEqual(json.loads(self.settings_path.read_text())["upstream_timeout"], 2.0)
        for bad in ({"listen_address": "0.0.0.0"}, {"dns_port": 8080}, {"nope": 1}):
            self.assertEqual(self.post("/api/settings", bad).status_code, 400)
        self.assertEqual(self.server.port, 53999)

    def test_settings_roll_back_when_new_port_is_busy(self):
        old_port = self.server.port
        self.server.settings["dns_port"] = old_port
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            other.bind(("127.0.0.1", 0))
            reply = self.post("/api/settings", {"dns_port": other.getsockname()[1]})
        self.assertEqual(reply.status_code, 409)
        self.assertTrue(self.server.running)
        self.assertEqual(self.server.port, old_port)
        self.assertFalse(self.settings_path.exists())

    def test_clear_history(self):
        self.ask("example.com")
        self.post("/api/history/clear")
        self.assertEqual(self.get("/api/history").get_json()["total"], 0)
        self.assertEqual(self.get("/api/history?status=weird").status_code, 400)

    def test_cross_site_requests_are_refused(self):
        url = "/api/lists/blacklist"
        data = {"domain": "evil.example"}
        self.assertEqual(self.post(url, data, headers={}).status_code, 403)
        self.assertEqual(self.post(url, data, headers={"X-DNSGuard-Token": "guess"}
                                   ).status_code, 403)
        other_site = {**self.headers, "Origin": "http://evil.example"}
        self.assertEqual(self.post(url, data, headers=other_site).status_code, 403)
        self.assertEqual(self.post("/api/server/stop", headers={}).status_code, 403)
        self.assertEqual(self.post("/api/history/clear", headers={}).status_code, 403)
        self.assertTrue(self.server.running)
        self.assertFalse(self.store.check("evil.example")["blocked"])
        own = {**self.headers, "Origin": BASE_URL}
        self.assertEqual(self.post(url, data, headers=own).status_code, 200)

    def test_dns_rebinding_host_is_refused(self):
        for host in ("http://evil.example:8080", "http://127.0.0.1.evil.example:8080",
                     "http://127.0.0.1:9999"):
            self.assertEqual(self.client.get("/", base_url=host).status_code, 403)
        self.assertEqual(self.client.get("/", base_url="http://localhost:8080").status_code, 200)


class RealProgram(unittest.TestCase):
    """Starts app.py as a separate process, exactly as the user would."""

    def setUp(self):
        import tempfile
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        from pathlib import Path
        self.folder = Path(folder.name)
        self.web_port, self.dns_port = free_port(), free_port()
        self.proxy_port = free_port()
        (self.folder / "config.json").write_text(json.dumps(
            {"dns_port": self.dns_port, "proxy_port": self.proxy_port}))
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def command(self, data="data", web_port=None):
        return [sys.executable, "-u", str(BASE_DIR / "app.py"), "--no-browser",
                "--web-port", str(web_port or self.web_port),
                "--config", str(self.folder / "config.json"),
                "--data-dir", str(self.folder / data), "--no-system-checks"]

    def start(self):
        process = subprocess.Popen(self.command(), stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True)

        def end():
            process.kill()
            process.wait(timeout=5)
            process.stdout.close()

        self.addCleanup(end)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            try:
                self.fetch("/api/ping")
                return process
            except OSError:
                time.sleep(0.1)
        self.fail("app.py did not start")

    def fetch(self, path):
        with self.opener.open(f"http://127.0.0.1:{self.web_port}{path}", timeout=3) as reply:
            return reply.read().decode()

    def test_app_serves_dashboard_and_dns_and_prevents_duplicates(self):
        self.start()
        self.assertIn("DNSGuard", self.fetch("/"))
        self.assertTrue(json.loads(self.fetch("/api/status"))["server"]["running"])
        reply = dns_client.query(DNSRecord.question(OFFLINE_DOMAIN), "127.0.0.1",
                                 self.dns_port, "UDP", 5)
        self.assertEqual(len(reply["record"].rr), 1)

        same_folder = subprocess.run(self.command(), capture_output=True, text=True, timeout=20)
        self.assertEqual(same_folder.returncode, 0)
        self.assertIn("already running", same_folder.stdout)
        other_folder = subprocess.run(self.command("data2"), capture_output=True,
                                      text=True, timeout=20)
        self.assertEqual(other_folder.returncode, 0)
        self.assertIn("Another copy of DNSGuard", other_folder.stdout)

    def test_dashboard_port_used_by_another_program(self):
        with socket.socket() as other:
            other.bind(("127.0.0.1", 0))
            other.listen()
            result = subprocess.run(self.command(web_port=other.getsockname()[1]),
                                    capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("being used by another program", result.stdout)

    def test_busy_dns_port_still_opens_the_dashboard(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            other.bind(("127.0.0.1", self.dns_port))
            self.start()
            server = json.loads(self.fetch("/api/status"))["server"]
        self.assertFalse(server["running"])
        self.assertIn("already used", server["error"])

    def test_old_protection_config_is_migrated_safely(self):
        """A config.json from the version with the system-wide Protection Mode is
        cleaned up: the old "mode" setting disappears, a copy is kept, DNSGuard
        starts on the normal test port (never port 53) and says what happened."""
        config_file = self.folder / "config.json"
        config_file.write_text(json.dumps(
            {"mode": "protection", "dns_port": self.dns_port, "proxy_port": self.proxy_port}))
        self.start()
        data = json.loads(self.fetch("/api/status"))
        self.assertTrue(data["server"]["running"])
        self.assertEqual(data["server"]["port"], self.dns_port)
        self.assertTrue(data["proxy"]["running"])
        self.assertIn("retired", data["legacy"]["note"])
        self.assertNotIn("mode", json.loads(config_file.read_text()))
        self.assertEqual(json.loads((self.folder / "config.json.old").read_text())["mode"],
                         "protection")

    def test_busy_proxy_port_still_opens_the_dashboard(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as other:
            other.bind(("127.0.0.1", self.proxy_port))
            other.listen()
            self.start()
            data = json.loads(self.fetch("/api/status"))
        self.assertTrue(data["server"]["running"])           # DNS itself is fine
        self.assertFalse(data["proxy"]["running"])
        self.assertIn("another program", data["proxy"]["error"])

    def test_real_proxy_asks_the_real_dns_server_and_labels_the_history(self):
        """Through the real program: a SOCKS5 request makes a real DNS query that
        DNSGuard answers and logs with the origin "browser". The offline test name
        resolves to a documentation address, which the proxy must refuse."""
        self.start()
        with socket.create_connection(("127.0.0.1", self.proxy_port), timeout=5) as sock:
            sock.sendall(b"\x05\x01\x00")
            self.assertEqual(sock.recv(2), b"\x05\x00")
            name = OFFLINE_DOMAIN.encode()
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + b"\x01\xbb")
            self.assertEqual(sock.recv(10)[1], 2)             # "not allowed by ruleset"
        history = json.loads(self.fetch("/api/history?search=offline-demo"))["rows"]
        self.assertTrue(history)
        self.assertTrue(all(row["origin"] == "browser" for row in history))
    def test_policy_is_saved_and_survives_a_restart(self):
        """Default Allow is the first policy. After switching to Default Deny on the
        dashboard it is written to config.json and still active after a restart, and
        the real DNS server really answers NXDOMAIN without needing the internet."""
        process = self.start()
        self.assertEqual(json.loads(self.fetch("/api/status"))["policy"], "default_allow")
        token = re.search(r'dnsguard-token" content="([0-9a-f]+)"', self.fetch("/")).group(1)
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.web_port}/api/policy", method="POST",
            data=json.dumps({"policy": "default_deny"}).encode(),
            headers={"X-DNSGuard-Token": token, "Content-Type": "application/json"})
        self.opener.open(request, timeout=5).read()
        self.assertEqual(json.loads((self.folder / "config.json").read_text())["policy"],
                         "default_deny")
        reply = dns_client.query(DNSRecord.question("example.com"), "127.0.0.1",
                                 self.dns_port, "UDP", 5)
        self.assertEqual(reply["record"].header.rcode, 3)             # NXDOMAIN, no restart
        process.kill()
        process.wait(timeout=5)
        process.stdout.close()

        self.start()
        self.assertEqual(json.loads(self.fetch("/api/status"))["policy"], "default_deny")
        reply = dns_client.query(DNSRecord.question("example.com"), "127.0.0.1",
                                 self.dns_port, "UDP", 5)
        self.assertEqual(reply["record"].header.rcode, 3)

    def test_command_line_tool(self):
        self.start()
        for extra in ([], ["--tcp"]):
            result = subprocess.run(
                [sys.executable, str(BASE_DIR / "test_dns.py"), OFFLINE_DOMAIN,
                 "--port", str(self.dns_port), *extra],
                capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("NOERROR", result.stdout)
            self.assertIn("OFFLINE TEST RECORD", result.stdout)


if __name__ == "__main__":
    unittest.main()

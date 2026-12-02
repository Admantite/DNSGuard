"""Tests for live enforcement (open proxy connections are re-checked when the rules change)
and for the Live Domain Monitor with its one-click rule actions.

The "website" is a local echo server that keeps every connection open, so a test can see
exactly when a tunnel is closed on BOTH sides. No internet and no real browser are used.
"""

import json
import socket
import struct
import threading
import time
import unittest
import unittest.mock

from helpers import DNSGuardTestCase, free_port
from test_browser_dashboard import BrowserPanelCase
from test_browser_proxy import PUBLIC_V6, ProxyCase, raw_socket

from dnsguard.config import POLICY_ALLOW, POLICY_DENY
from dnsguard.domains import (BLOCKED_BLACKLIST, BLOCKED_DENY, DomainStore, RuleConflict)

PUBLIC_V4 = "93.184.216.34"


class EchoSite:
    """Answers every message with 'echo:' + message and keeps the connection open."""

    def __init__(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(32)
        self.port = self.listener.getsockname()[1]
        self.open = 0
        self.lock = threading.Lock()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with self.lock:
                self.open += 1
            threading.Thread(target=self.handle, args=(connection,), daemon=True).start()

    def handle(self, connection):
        try:
            connection.settimeout(30)
            while True:
                data = connection.recv(4096)
                if not data:
                    break
                connection.sendall(b"echo:" + data)
        except OSError:
            pass
        finally:
            connection.close()
            with self.lock:
                self.open -= 1

    def wait_until_open(self, count, seconds=3):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.open == count:
                return True
            time.sleep(0.02)
        return self.open == count

    def close(self):
        self.listener.close()


def wait_for(condition, seconds=3):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return condition()


def is_closed(sock):
    """True if the other side has closed the connection (end of file or reset)."""
    sock.settimeout(3)
    try:
        return sock.recv(10) == b""
    except (ConnectionError, OSError):
        return True


class LiveCase(ProxyCase):
    """ProxyCase, but with an echo site and the proxy asking the DNS engine (as in the app)."""

    def setUp(self):
        super().setUp()
        self.echo = EchoSite()
        self.addCleanup(self.echo.close)
        self.proxy.permit = self.server.permits           # exactly what app.py does
        self.proxy.connect = self._connect

    def _connect(self, address, port, timeout):
        self.connections.append((address, port))
        return raw_socket(self.echo.port)

    def tunnel(self, host, port=443):
        code, sock = self.socks(host, port)
        self.assertEqual(code, 0, f"could not open a tunnel to {host}")
        sock.settimeout(3)
        sock.sendall(b"hi")
        self.assertEqual(sock.recv(100), b"echo:hi")      # the tunnel really works
        return sock

    def works(self, sock):
        sock.settimeout(3)
        try:
            sock.sendall(b"again")
            return sock.recv(100) == b"echo:again"
        except OSError:
            return False

    def hosts(self):
        return sorted(item["host"] for item in self.proxy.connections())

    def deny(self):
        self.server.settings = {**self.server.settings, "policy": POLICY_DENY}

    def allow_all(self):
        self.server.settings = {**self.server.settings, "policy": POLICY_ALLOW}


class RegistryAndEnforcement(LiveCase):
    def test_the_registry_describes_every_open_connection(self):
        before = time.time()
        sock = self.tunnel("example.com", 443)
        self.tunnel("example.org", 80)
        items = {item["host"]: item for item in self.proxy.connections()}
        self.assertEqual(sorted(items), ["example.com", "example.org"])
        self.assertEqual((items["example.com"]["address"], items["example.com"]["port"]),
                         (PUBLIC_V4, 443))
        self.assertEqual(items["example.org"]["port"], 80)
        self.assertTrue(before <= items["example.com"]["since"] <= time.time())
        sock.close()                                     # a finished connection leaves the registry
        self.assertTrue(wait_for(lambda: self.hosts() == ["example.org"]))

    def test_blacklisting_closes_the_open_tunnel_on_both_sides(self):
        sock = self.tunnel("example.com")
        self.assertTrue(self.echo.wait_until_open(1))
        self.store.add("blacklist", "example.com", True)
        self.assertEqual(self.proxy.enforce(), 1)
        self.assertTrue(is_closed(sock))                  # the browser side
        self.assertTrue(self.echo.wait_until_open(0))     # the website side
        self.assertTrue(wait_for(lambda: self.hosts() == []))
        self.assertEqual(self.proxy.terminated, 1)

    def test_without_enforce_the_old_tunnel_keeps_working(self):
        """This is the original problem: a rule change alone does not touch open tunnels."""
        sock = self.tunnel("example.com")
        self.store.add("blacklist", "example.com", True)
        self.assertTrue(self.works(sock))

    def test_unrelated_permitted_connections_are_not_touched(self):
        blocked = self.tunnel("example.com")
        kept = self.tunnel("example.org")
        self.store.add("blacklist", "example.com", True)
        self.assertEqual(self.proxy.enforce(), 1)
        self.assertTrue(is_closed(blocked))
        self.assertTrue(self.works(kept))
        self.assertEqual(self.hosts(), ["example.org"])

    def test_subdomain_rules(self):
        www, sub, apex = (self.tunnel("www.example.com"), self.tunnel("a.b.example.com"),
                          self.tunnel("example.com"))
        self.store.add("blacklist", "example.com", False)          # exact name only
        self.assertEqual(self.proxy.enforce(), 1)
        self.assertTrue(is_closed(apex))
        self.assertTrue(self.works(www) and self.works(sub))
        self.store.add("blacklist", "example.com", True)           # now with subdomains
        self.assertEqual(self.proxy.enforce(), 2)
        self.assertTrue(is_closed(www) and is_closed(sub))

    def test_whitelist_precedence_keeps_a_tunnel(self):
        www, apex = self.tunnel("www.example.com"), self.tunnel("example.com")
        self.store.add("whitelist", "www.example.com", False)
        self.store.add("blacklist", "example.com", True)
        self.assertEqual(self.proxy.enforce(), 1)
        self.assertTrue(is_closed(apex))
        self.assertTrue(self.works(www))
        self.store.remove("whitelist", "www.example.com")
        self.assertEqual(self.proxy.enforce(), 1)
        self.assertTrue(is_closed(www))

    def test_a_whitelist_change_never_closes_anything(self):
        sock = self.tunnel("example.com")
        self.store.add("whitelist", "example.com", True)
        self.assertEqual(self.proxy.enforce(), 0)
        self.assertTrue(self.works(sock))

    def test_switching_policy_closes_what_is_no_longer_allowed(self):
        kept, dropped = self.tunnel("example.com"), self.tunnel("example.org")
        self.store.add("whitelist", "example.com", False)
        self.deny()
        self.assertEqual(self.proxy.enforce(), 1)
        self.assertTrue(is_closed(dropped))
        self.assertTrue(self.works(kept))
        self.allow_all()
        self.assertEqual(self.proxy.enforce(), 0)                  # allowing closes nothing
        self.assertTrue(self.works(kept))
        self.deny()
        self.store.remove("whitelist", "example.com")
        self.assertEqual(self.proxy.enforce(), 1)
        self.assertTrue(is_closed(kept))

    def test_new_connections_are_refused_then_succeed_again_without_a_restart(self):
        starts = (self.proxy.start_count, self.server.start_count)
        self.store.add("blacklist", "example.com", True)
        self.assertEqual(self.socks("example.com")[0], 4)
        self.store.remove("blacklist", "example.com")
        self.assertEqual(self.socks("example.com")[0], 0)
        self.deny()
        self.assertEqual(self.socks("example.com")[0], 4)
        self.store.add("whitelist", "example.com", False)
        self.assertEqual(self.socks("example.com")[0], 0)
        self.assertEqual((self.proxy.start_count, self.server.start_count), starts)

    def test_disconnect_closes_one_name_and_changes_no_rule(self):
        one, other = self.tunnel("example.com"), self.tunnel("example.org")
        self.assertEqual(self.proxy.disconnect("Example.com."), 1)
        self.assertTrue(is_closed(one))
        self.assertTrue(self.works(other))
        self.assertEqual(self.proxy.disconnect("example.com"), 0)
        self.assertEqual(self.socks("example.com")[0], 0)           # still allowed
        self.assertEqual(self.store.snapshot()["blacklist"], [])

    def test_a_connection_whose_browser_has_gone_does_not_linger(self):
        """The browser closes (or is closed) but the website keeps its side open: the
        tunnel must still disappear after a short grace period."""
        from dnsguard import browser_proxy
        holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)    # a site that never closes
        holder.bind(("127.0.0.1", 0))
        holder.listen(4)
        self.addCleanup(holder.close)
        self.proxy.connect = lambda address, port, timeout: raw_socket(holder.getsockname()[1])
        with unittest.mock.patch.object(browser_proxy, "FINISHED_TIMEOUT", 0.5):
            code, sock = self.socks("example.com")
            self.assertEqual(code, 0)
            self.assertEqual(self.hosts(), ["example.com"])
            sock.close()                                              # the browser goes away
            self.assertTrue(wait_for(lambda: self.hosts() == [], seconds=5))

    def test_stopping_the_proxy_empties_the_registry(self):
        sock = self.tunnel("example.com")
        self.proxy.stop()
        self.assertTrue(is_closed(sock))
        self.assertTrue(wait_for(lambda: self.hosts() == []))

    def test_without_a_permit_function_nothing_is_ever_closed(self):
        self.proxy.permit = None
        sock = self.tunnel("example.com")
        self.store.add("blacklist", "example.com", True)
        self.assertEqual(self.proxy.enforce(), 0)
        self.assertTrue(self.works(sock))


class RaceConditions(LiveCase):
    def test_a_rule_change_while_a_connection_is_being_set_up_cannot_slip_through(self):
        """The name is allowed when DNS answers, then blocked BEFORE the connection is
        registered. The check at registration time must refuse it."""
        entered, gate = threading.Event(), threading.Event()
        original = self._connect

        def slow_connect(address, port, timeout):
            entered.set()
            gate.wait(5)
            return original(address, port, timeout)

        self.proxy.connect = slow_connect
        result = {}
        thread = threading.Thread(target=lambda: result.update(code=self.socks("example.com")[0]))
        thread.start()
        self.assertTrue(entered.wait(5))
        self.store.add("blacklist", "example.com", True)
        self.assertEqual(self.proxy.enforce(), 0)         # nothing is registered yet
        gate.set()
        thread.join(5)
        self.assertEqual(result["code"], 4)               # refused at registration
        self.assertEqual(self.hosts(), [])
        self.assertTrue(self.echo.wait_until_open(0))     # the half-made connection was closed

    def test_changing_rules_while_many_connections_come_and_go(self):
        stop, problems = threading.Event(), []

        def browser():
            while not stop.is_set():
                try:
                    code, sock = self.socks("example.com")
                    if code == 0:
                        sock.sendall(b"x")
                        sock.recv(10)
                    sock.close()
                except (OSError, AssertionError):
                    pass

        threads = [threading.Thread(target=browser) for _ in range(4)]
        for thread in threads:
            thread.start()
        try:
            for _ in range(15):
                self.store.add("blacklist", "example.com", True)
                self.proxy.enforce()
                time.sleep(0.03)
                self.store.remove("blacklist", "example.com")
                self.proxy.enforce()
                time.sleep(0.03)
            self.store.add("blacklist", "example.com", True)      # the final word: blocked
            self.proxy.enforce()
            time.sleep(0.3)
            leftovers = [item for item in self.proxy.connections() if item["host"] == "example.com"]
            if leftovers:
                problems.append(leftovers)
        finally:
            stop.set()
            for thread in threads:
                thread.join(10)
        self.assertEqual(problems, [])
        self.assertEqual(self.socks("example.com")[0], 4)


class RuleActions(unittest.TestCase):
    """DomainStore.block / allow / reset: the one-click rule changes."""

    def setUp(self):
        import tempfile
        from pathlib import Path
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "lists.json"
        self.store = DomainStore(self.path)

    def entries(self, name):
        return {item["domain"]: item["subdomains"] for item in self.store.snapshot()[name]}

    def test_block_adds_a_blacklist_entry_with_subdomains(self):
        result = self.store.block("Example.com")
        self.assertEqual(self.entries("blacklist"), {"example.com": True})
        self.assertEqual(result["decision"]["decision"], BLOCKED_BLACKLIST)
        self.assertEqual(result["added"], ["blacklist entry for example.com (with subdomains)"])
        self.assertTrue(self.store.check("www.example.com")["blocked"])

    def test_block_removes_only_the_names_own_whitelist_entry(self):
        self.store.add("whitelist", "example.com", False)
        self.store.add("whitelist", "other.org", True)
        result = self.store.block("example.com")
        self.assertEqual(self.entries("whitelist"), {"other.org": True})
        self.assertEqual(result["removed"], ["whitelist entry for example.com"])
        self.assertTrue(self.store.check("example.com")["blocked"])

    def test_block_says_so_when_a_subdomain_whitelist_entry_is_removed(self):
        self.store.add("whitelist", "example.com", True)
        result = self.store.block("example.com")
        self.assertTrue(any("also covered the subdomains" in note for note in result["notes"]))

    def test_block_explains_a_conflict_with_a_broader_whitelist_entry_and_changes_nothing(self):
        self.store.add("whitelist", "example.com", True)
        with self.assertRaises(RuleConflict) as caught:
            self.store.block("www.example.com")
        message = str(caught.exception)
        self.assertIn("'example.com'", message)
        self.assertIn("whitelist always wins", message)
        self.assertEqual(self.entries("whitelist"), {"example.com": True})   # untouched
        self.assertEqual(self.entries("blacklist"), {})
        self.assertFalse(self.store.check("www.example.com")["blocked"])

    def test_block_when_already_blocked_by_a_broader_blacklist_entry(self):
        self.store.add("blacklist", "example.com", True)
        result = self.store.block("www.example.com")
        self.assertIn("already blocked", result["message"])
        self.assertEqual(self.entries("blacklist"), {"example.com": True})   # nothing added

    def test_block_under_default_deny_still_adds_an_explicit_entry(self):
        result = self.store.block("example.com", POLICY_DENY)
        self.assertEqual(self.entries("blacklist"), {"example.com": True})
        self.assertEqual(result["decision"]["decision"], BLOCKED_BLACKLIST)

    def test_allow_removes_the_names_own_blacklist_entry(self):
        self.store.add("blacklist", "example.com", False)
        self.store.add("blacklist", "other.org", True)
        result = self.store.allow("example.com")
        self.assertEqual(self.entries("blacklist"), {"other.org": True})
        self.assertEqual(self.entries("whitelist"), {})
        self.assertFalse(result["decision"]["blocked"])

    def test_allow_keeps_a_broader_blacklist_entry_and_whitelists_only_the_name(self):
        self.store.add("blacklist", "example.com", True)
        result = self.store.allow("www.example.com")
        self.assertEqual(self.entries("blacklist"), {"example.com": True})   # NOT removed
        self.assertEqual(self.entries("whitelist"), {"www.example.com": False})
        self.assertFalse(self.store.check("www.example.com")["blocked"])
        self.assertTrue(self.store.check("example.com")["blocked"])
        self.assertTrue(self.store.check("other.example.com")["blocked"])    # unrelated names stay
        self.assertTrue(any("stays for all other names" in note for note in result["notes"]))

    def test_allow_overrides_an_imported_list_without_touching_it(self):
        self.store.import_list("Sample", "s.txt", b"ads.test\n")
        self.store.allow("ads.test")
        self.assertEqual(len(self.store.snapshot()["imports"]), 1)
        self.assertFalse(self.store.check("ads.test")["blocked"])
        self.assertEqual(self.entries("whitelist"), {"ads.test": False})

    def test_allow_under_default_deny_adds_an_exact_whitelist_entry(self):
        result = self.store.allow("example.com", POLICY_DENY)
        self.assertEqual(self.entries("whitelist"), {"example.com": False})
        self.assertFalse(result["decision"]["blocked"])
        self.assertTrue(self.store.check("www.example.com", POLICY_DENY)["blocked"])

    def test_allow_when_already_allowed_changes_nothing(self):
        result = self.store.allow("example.com")
        self.assertIn("already allowed", result["message"])
        self.assertEqual((self.entries("blacklist"), self.entries("whitelist")), ({}, {}))

    def test_reset_removes_only_the_names_own_entries(self):
        self.store.add("blacklist", "example.com", True)
        self.store.add("blacklist", "www.example.com", False)
        self.store.add("whitelist", "www.example.com", False)
        result = self.store.reset("www.example.com")
        self.assertEqual(len(result["removed"]), 2)
        self.assertEqual(self.entries("blacklist"), {"example.com": True})   # the parent stays
        self.assertEqual(self.entries("whitelist"), {})
        self.assertTrue(result["decision"]["blocked"])                       # parent now decides
        self.assertIn("Now:", result["message"])

    def test_reset_without_an_own_rule_says_so(self):
        result = self.store.reset("example.com")
        self.assertIn("no rule of its own", result["message"])

    def test_every_change_is_saved_to_lists_json(self):
        self.store.block("example.com")
        self.store.allow("other.org", POLICY_DENY)
        again = DomainStore(self.path)
        self.assertTrue(again.check("example.com")["blocked"])
        self.assertFalse(again.check("other.org", POLICY_DENY)["blocked"])

    def test_bad_domains_are_refused(self):
        for action in (self.store.block, self.store.allow, self.store.reset):
            for bad in ("", "8.8.8.8", "http://example.com/", 5, None, "intranet"):
                with self.subTest(action=action.__name__, bad=bad):
                    with self.assertRaises(ValueError):
                        action(bad)


class LiveDashboard(BrowserPanelCase):
    """The dashboard API with a real proxy that asks the DNS engine, and an echo site."""

    def setUp(self):
        super().setUp()
        self.upstream.ipv4, self.upstream.ipv6 = PUBLIC_V4, PUBLIC_V6
        self.echo = EchoSite()
        self.addCleanup(self.echo.close)
        self.proxy.permit = self.server.permits
        self.proxy.connect = lambda address, port, timeout: raw_socket(self.echo.port)
        self.start_dnsguard()

    def tunnel(self, host):
        sock = raw_socket(self.proxy.port)
        self.addCleanup(sock.close)
        sock.sendall(b"\x05\x01\x00")
        self.assertEqual(sock.recv(2), b"\x05\x00")
        name = host.encode()
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack("!H", 443))
        reply = sock.recv(10)
        self.assertEqual(reply[1], 0, f"tunnel to {host} refused")
        sock.sendall(b"ping")
        self.assertEqual(sock.recv(100), b"echo:ping")
        return sock

    def action(self, domain, action, **options):
        return self.post("/api/monitor/action", {"domain": domain, "action": action}, **options)

    def monitor(self, query=""):
        return self.get("/api/monitor" + query).get_json()

    def rows(self, query=""):
        return {row["domain"]: row for row in self.monitor(query)["rows"]}

    def lists(self):
        return {name: {item["domain"]: item["subdomains"] for item in items}
                for name, items in self.store.snapshot().items() if name != "imports"}


class EverythingThatChangesRulesClosesConnections(LiveDashboard):
    def test_adding_and_removing_a_blacklist_entry(self):
        sock = self.tunnel("example.com")
        reply = self.post("/api/lists/blacklist", {"domain": "example.com", "subdomains": True})
        self.assertEqual(reply.get_json()["disconnected"], 1)
        self.assertTrue(is_closed(sock))
        reply = self.client.delete("/api/lists/blacklist", base_url="http://127.0.0.1:8080",
                                   json={"domain": "example.com"}, headers=self.headers)
        self.assertEqual(reply.get_json()["disconnected"], 0)
        self.tunnel("example.com")                                   # allowed again, no restart

    def test_policy_change(self):
        sock = self.tunnel("example.com")
        data = self.post("/api/policy", {"policy": "default_deny"}).get_json()
        self.assertEqual(data["disconnected"], 1)
        self.assertTrue(is_closed(sock))
        self.assertEqual(self.post("/api/policy", {"policy": "default_allow"}).get_json()
                         ["disconnected"], 0)
        self.tunnel("example.com")

    def test_importing_and_removing_a_blocklist(self):
        import io
        sock = self.tunnel("example.com")
        reply = self.client.post("/api/import", base_url="http://127.0.0.1:8080",
                                 headers=self.headers, content_type="multipart/form-data",
                                 data={"file": (io.BytesIO(b"example.com\n"), "bad.txt"),
                                       "name": "Bad", "subdomains": "true"})
        info = reply.get_json()
        self.assertEqual(info["disconnected"], 1)
        self.assertTrue(is_closed(sock))
        removed = self.client.delete(f"/api/import/{info['id']}", base_url="http://127.0.0.1:8080",
                                     headers=self.headers).get_json()
        self.assertEqual(removed["disconnected"], 0)
        self.tunnel("example.com")


class MonitorData(LiveDashboard):
    def test_rows_combine_dns_history_with_open_connections(self):
        sock = self.tunnel("example.com")
        self.store.add("blacklist", "blocked.org", True)
        self.socks_blocked("blocked.org")
        self.post("/api/test", {"domain": "dashboard-only.com", "type": "A", "protocol": "UDP"})
        rows = self.rows()
        row = rows["example.com"]
        self.assertEqual((row["allowed"], row["blocked"], row["active"]), (2, 0, 1))
        self.assertEqual(row["total"], 2)                              # A and AAAA
        self.assertIn(PUBLIC_V4, row["addresses"])
        self.assertEqual(row["decision"]["decision"], "Allowed by default")
        self.assertTrue(row["last_seen"])
        blocked = rows["blocked.org"]
        self.assertEqual((blocked["allowed"], blocked["blocked"], blocked["active"]), (0, 1, 0))
        self.assertEqual(blocked["addresses"], [])                     # never resolved
        self.assertEqual(blocked["decision"]["list"], "blacklist")
        self.assertEqual(blocked["decision"]["matched"], "blocked.org")
        self.assertIn("Blacklist", blocked["decision"]["reason"])
        self.assertEqual(rows["dashboard-only.com"]["active"], 0)
        self.assertEqual(self.monitor()["active_total"], 1)
        sock.close()
        self.assertTrue(wait_for(lambda: self.rows()["example.com"]["active"] == 0))
        self.assertEqual(self.rows()["example.com"]["total"], 2)       # history stays

    def socks_blocked(self, host):
        sock = raw_socket(self.proxy.port)
        self.addCleanup(sock.close)
        sock.sendall(b"\x05\x01\x00")
        sock.recv(2)
        name = host.encode()
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack("!H", 443))
        self.assertEqual(sock.recv(10)[1], 4)

    def test_current_decision_follows_the_rules_and_policy(self):
        self.ask("example.com")
        self.assertEqual(self.rows()["example.com"]["decision"]["decision"], "Allowed by default")
        self.post("/api/policy", {"policy": "default_deny"})
        decision = self.rows()["example.com"]["decision"]
        self.assertEqual((decision["blocked"], decision["decision"]), (True, BLOCKED_DENY))
        self.post("/api/lists/whitelist", {"domain": "example.com", "subdomains": False})
        self.assertEqual(self.rows()["example.com"]["decision"]["decision"], "Allowed by whitelist")

    def test_search_and_filters(self):
        self.tunnel("example.com")
        self.ask("quiet.org")
        self.store.add("blacklist", "quiet.org", False)
        self.assertEqual(sorted(self.rows("?search=EXAMPLE")), ["example.com"])
        self.assertEqual(sorted(self.rows("?filter=active")), ["example.com"])
        self.assertEqual(sorted(self.rows("?filter=blocked")), ["quiet.org"])
        self.assertEqual(sorted(self.rows("?filter=allowed")), ["example.com"])
        self.assertEqual(sorted(self.rows("?filter=all")), ["example.com", "quiet.org"])
        self.assertEqual(self.get("/api/monitor?filter=bogus").status_code, 400)
        self.assertEqual(list(self.monitor()["rows"])[0]["domain"], "example.com")   # open first

    def test_an_open_connection_without_history_is_still_listed(self):
        self.tunnel("example.com")
        self.post("/api/history/clear")
        row = self.rows()["example.com"]
        self.assertEqual((row["total"], row["active"]), (0, 1))

    def test_connection_checks_are_not_listed(self):
        from dnsguard.dns_server import new_check_name
        self.browser_lookup(new_check_name())
        self.assertEqual([r for r in self.rows() if r.endswith(".verify.dnsguard.test")], [])

    def test_the_status_counts_open_connections(self):
        self.tunnel("example.com")
        self.assertEqual(self.status()["proxy"]["active"], 1)


class OneClickActions(LiveDashboard):
    def test_block_saves_the_rule_and_closes_the_open_connection(self):
        sock, other = self.tunnel("example.com"), self.tunnel("example.org")
        data = self.action("example.com", "block").get_json()
        self.assertEqual(data["disconnected"], 1)
        self.assertIn("now blocked", data["message"])
        self.assertIn("Closed 1 open connection", data["message"])
        self.assertTrue(is_closed(sock))
        self.assertEqual(self.lists()["blacklist"], {"example.com": True})
        self.assertEqual(self.rows()["example.com"]["decision"]["decision"], "Blocked by blacklist")
        other.sendall(b"still")
        self.assertEqual(other.recv(100), b"echo:still")               # unrelated: untouched
        self.assertEqual(json.loads(self.store.path.read_text())["blacklist"]["example.com"]
                         ["subdomains"], True)                         # persisted

    def test_allow_lets_fresh_connections_through_without_a_restart(self):
        self.action("example.com", "block")
        data = self.action("example.com", "allow").get_json()
        self.assertEqual(self.lists()["blacklist"], {})
        self.assertFalse(data["decision"]["blocked"])
        self.tunnel("example.com")

    def test_allow_under_a_broader_block_keeps_the_broad_rule(self):
        self.store.add("blacklist", "example.com", True)
        data = self.action("www.example.com", "allow").get_json()
        self.assertEqual(self.lists()["blacklist"], {"example.com": True})
        self.assertEqual(self.lists()["whitelist"], {"www.example.com": False})
        self.assertTrue(any("stays for all other names" in note for note in data["notes"]))
        self.tunnel("www.example.com")
        self.assertEqual(self.action("other.example.com", "block").status_code, 200)

    def test_allow_under_default_deny(self):
        self.post("/api/policy", {"policy": "default_deny"})
        self.assertEqual(self.action("example.com", "allow").status_code, 200)
        self.assertEqual(self.lists()["whitelist"], {"example.com": False})
        self.tunnel("example.com")

    def test_block_conflict_is_explained_and_nothing_changes(self):
        self.store.add("whitelist", "example.com", True)
        reply = self.action("www.example.com", "block")
        self.assertEqual(reply.status_code, 409)
        data = reply.get_json()
        self.assertTrue(data["conflict"])
        self.assertIn("whitelist always wins", data["error"])
        self.assertEqual(self.lists(), {"blacklist": {}, "whitelist": {"example.com": True}})

    def test_reset_removes_the_own_rule_and_keeps_the_parent(self):
        self.store.add("blacklist", "example.com", True)
        self.store.add("whitelist", "www.example.com", False)
        sock = self.tunnel("www.example.com")
        data = self.action("www.example.com", "reset").get_json()
        self.assertEqual(self.lists(), {"blacklist": {"example.com": True}, "whitelist": {}})
        self.assertEqual(data["disconnected"], 1)                      # the parent now blocks it
        self.assertTrue(is_closed(sock))

    def test_disconnect_closes_connections_and_keeps_the_rules(self):
        sock, other = self.tunnel("example.com"), self.tunnel("example.org")
        data = self.action("example.com", "disconnect").get_json()
        self.assertEqual(data["disconnected"], 1)
        self.assertTrue(is_closed(sock))
        other.sendall(b"ok")
        self.assertEqual(other.recv(100), b"echo:ok")
        self.assertEqual(self.lists(), {"blacklist": {}, "whitelist": {}})
        self.tunnel("example.com")                                     # reconnecting is allowed

    def test_bad_requests(self):
        self.assertEqual(self.action("example.com", "delete-everything").status_code, 400)
        self.assertEqual(self.action("", "block").status_code, 400)
        self.assertEqual(self.action("8.8.8.8", "allow").status_code, 400)
        self.assertEqual(self.post("/api/monitor/action", {"action": "block"}).status_code, 400)
        self.assertEqual(self.post("/api/monitor/action", "text").status_code, 400)
        self.assertEqual(self.lists(), {"blacklist": {}, "whitelist": {}})

    def test_all_actions_need_the_token_origin_and_host_checks(self):
        sock = self.tunnel("example.com")
        for action in ("block", "allow", "reset", "disconnect"):
            with self.subTest(action=action):
                self.assertEqual(self.action("example.com", action, headers={}).status_code, 403)
                self.assertEqual(self.action("example.com", action, headers={
                    **self.headers, "Origin": "http://evil.example"}).status_code, 403)
                self.assertEqual(self.client.post(
                    "/api/monitor/action", base_url="http://evil.example:8080",
                    headers=self.headers, json={"domain": "example.com", "action": action}
                ).status_code, 403)
        self.assertEqual(self.get("/api/monitor/action").status_code, 405)
        self.assertEqual(self.lists(), {"blacklist": {}, "whitelist": {}})
        sock.sendall(b"alive")
        self.assertEqual(sock.recv(100), b"echo:alive")                # nothing was closed
        self.assertEqual(self.get("/api/monitor").status_code, 200)    # reading is allowed


class OneEnginePolicy(DNSGuardTestCase):
    def test_the_proxy_and_the_dns_server_use_the_same_decision(self):
        self.store.add("blacklist", "a.com", True)
        for policy in (POLICY_ALLOW, POLICY_DENY):
            self.server.settings = {**self.server.settings, "policy": policy}
            for name in ("a.com", "www.a.com", "b.com"):
                with self.subTest(policy=policy, name=name):
                    self.assertEqual(self.server.permits(name),
                                     not self.server.decision_for(name)["blocked"])
        self.assertTrue(self.server.permits("b.com") is False)          # Default Deny now


if __name__ == "__main__":
    unittest.main()

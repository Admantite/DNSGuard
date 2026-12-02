"""Tests for the SOCKS5 browser proxy.

Every test talks to a REAL proxy socket and a REAL DNSGuard DNS server, and the
DNS server asks a fake upstream resolver. The only thing replaced is the last
step, "connect to the website": the proxy connects to a small local fake site
instead of the real internet, and the tests record which numeric address and
port the proxy tried to reach.
"""

import socket
import struct
import threading
import time
import unittest
from unittest import mock

from helpers import DNSGuardTestCase, free_port

from dnsguard import browser_proxy
from dnsguard.browser_proxy import BrowserProxy, DNSGuardResolver, ResolveError, is_public

PUBLIC_V4 = "93.184.216.34"
PUBLIC_V6 = "2606:2800:220:1:248:1893:25c8:1946"


def raw_socket(port):
    """Connect to a local port WITHOUT the system resolver (raw numeric connect)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    sock.connect(("127.0.0.1", port))
    return sock


class FakeSite:
    """A tiny local 'website': answers every request with 'site:' + what it received.
    It reads until the client has finished sending, so half-closing is tested too."""

    def __init__(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(connection,), daemon=True).start()

    @staticmethod
    def handle(connection):
        with connection:
            connection.settimeout(5)
            received = b""
            try:
                while True:
                    chunk = connection.recv(4096)
                    if not chunk:
                        break
                    received += chunk
                    if received.endswith(b"."):          # a message that ends with a dot
                        break
                connection.sendall(b"site:" + received)
            except OSError:
                pass

    def close(self):
        self.listener.close()


class ProxyCase(DNSGuardTestCase):
    def setUp(self):
        super().setUp()
        self.upstream.ipv4, self.upstream.ipv6 = PUBLIC_V4, PUBLIC_V6
        self.site = FakeSite()
        self.addCleanup(self.site.close)
        self.connections = []                  # every (address, port) the proxy tried

        def connect(address, port, timeout):
            self.connections.append((address, port))
            return raw_socket(self.site.port)

        self.proxy = BrowserProxy(DNSGuardResolver(self.server, self.log),
                                  free_port(), connect=connect)
        self.proxy.start()
        self.addCleanup(self.proxy.stop)

    def socks(self, host, port=443, address_type=3, command=1):
        """Do a SOCKS5 CONNECT like a browser. Returns (reply code, open socket)."""
        sock = raw_socket(self.proxy.port)
        self.addCleanup(sock.close)
        sock.sendall(b"\x05\x01\x00")
        self.assertEqual(sock.recv(2), b"\x05\x00")
        if address_type == 3:
            name = host.encode()
            address = bytes([len(name)]) + name
        else:
            address = host
        sock.sendall(bytes([5, command, 0, address_type]) + address + struct.pack("!H", port))
        return sock.recv(10)[1], sock

    def origins(self, domain):
        return {row["origin"] for row in self.rows() if row["domain"] == domain}

    def exchange(self, sock, message):
        sock.sendall(message)
        return sock.recv(4096)


class AllowedConnections(ProxyCase):
    def test_allowed_site_connects_to_the_address_dnsguard_returned(self):
        code, sock = self.socks("example.com")
        self.assertEqual(code, 0)
        self.assertEqual(self.exchange(sock, b"hello."), b"site:hello.")
        # IPv4 first; the number comes from DNSGuard, not from any other lookup.
        self.assertEqual(self.connections, [(PUBLIC_V4, 443)])

    def test_the_proxy_sends_real_dns_packets_to_dnsguard(self):
        self.socks("example.com")
        asked = {(name, qtype) for _, name, qtype in self.upstream.seen}
        self.assertEqual(asked, {("example.com", "A"), ("example.com", "AAAA")})
        rows = [row for row in self.wait_for_rows(2) if row["domain"] == "example.com"]
        self.assertEqual({row["qtype"] for row in rows}, {"A", "AAAA"})
        self.assertTrue(all(row["status"] == "allowed" and row["origin"] == "browser"
                            for row in rows))

    def test_port_80_is_allowed_and_uppercase_names_are_normalised(self):
        code, _ = self.socks("EXAMPLE.com.", 80)
        self.assertEqual(code, 0)
        self.assertEqual(self.connections, [(PUBLIC_V4, 80)])

    def test_data_flows_both_ways_and_half_close_works(self):
        _, sock = self.socks("example.com")
        sock.sendall(b"no dot at the end")
        sock.shutdown(socket.SHUT_WR)              # "I am finished sending"
        self.assertEqual(sock.recv(4096), b"site:no dot at the end")

    def test_dashboard_and_command_line_queries_are_not_labelled_as_browser(self):
        self.ask("direct.example.com")             # a plain DNS client
        self.assertEqual(self.origins("direct.example.com"), {""})
        self.socks("viaproxy.example.com")
        self.assertEqual(self.origins("viaproxy.example.com"), {"browser"})

    def test_system_resolver_is_never_used(self):
        def forbidden(*args, **kwargs):
            raise AssertionError("the system resolver must not be used")

        with mock.patch("socket.getaddrinfo", forbidden), \
                mock.patch("socket.gethostbyname", forbidden), \
                mock.patch("socket.gethostbyname_ex", forbidden):
            code, _ = self.socks("example.com")
        self.assertEqual(code, 0)


class CnameHandling(ProxyCase):
    def test_alias_answer_that_includes_the_target_addresses(self):
        self.upstream.cnames["www.example.com"] = "target.example.net"
        self.assertEqual(self.proxy.resolver.resolve("www.example.com"), [PUBLIC_V4, PUBLIC_V6])

    def test_alias_answer_without_addresses_is_followed(self):
        self.upstream.cnames["www.example.com"] = "target.example.net"
        self.upstream.cname_only.add("www.example.com")
        self.assertEqual(self.proxy.resolver.resolve("www.example.com"), [PUBLIC_V4, PUBLIC_V6])
        asked = {name for _, name, _ in self.upstream.seen}
        self.assertIn("target.example.net", asked)         # the second question

    def test_alias_loop_is_refused(self):
        self.upstream.cnames["a.example.com"] = "b.example.com"
        self.upstream.cnames["b.example.com"] = "a.example.com"
        self.upstream.cname_only.update({"a.example.com", "b.example.com"})
        with self.assertRaises(ResolveError):
            self.proxy.resolver.resolve("a.example.com")

    def test_alias_through_the_proxy_connects(self):
        self.upstream.cnames["www.example.com"] = "target.example.net"
        code, _ = self.socks("www.example.com")
        self.assertEqual(code, 0)
        self.assertEqual(self.connections, [(PUBLIC_V4, 443)])


class ListsDecideEverything(ProxyCase):
    def test_blacklisted_domain_is_refused_and_nothing_is_connected(self):
        self.store.add("blacklist", "example.com", True)
        for host in ("example.com", "www.example.com"):
            with self.subTest(host=host):
                code, _ = self.socks(host)
                self.assertEqual(code, 4)                  # host unreachable
        self.assertEqual(self.connections, [])
        self.assertEqual(self.upstream.seen, [])           # blocked: never asked upstream
        blocked = [row for row in self.rows() if row["status"] == "blocked"]
        self.assertTrue(blocked)
        self.assertTrue(all(row["origin"] == "browser" and row["rcode"] == "NXDOMAIN"
                            for row in blocked))
        self.assertEqual(self.proxy.refused, 2)

    def test_whitelist_beats_blacklist(self):
        self.store.add("blacklist", "example.com", True)
        self.store.add("whitelist", "www.example.com", False)
        self.assertEqual(self.socks("www.example.com")[0], 0)
        self.assertEqual(self.socks("example.com")[0], 4)

    def test_removing_the_block_and_whitelisting_work_for_new_connections(self):
        self.store.add("blacklist", "example.com", True)
        self.assertEqual(self.socks("example.com")[0], 4)
        self.store.add("whitelist", "example.com", True)
        self.assertEqual(self.socks("example.com")[0], 0)
        self.assertEqual(self.socks("blog.example.com")[0], 0)

    def test_blacklist_applies_to_the_ipv6_question_too(self):
        self.store.add("blacklist", "example.com", False)
        self.socks("example.com")
        self.assertEqual({row["qtype"] for row in self.wait_for_rows(1)
                          if row["domain"] == "example.com"}, {"A"})   # stopped at the A answer


class DNSFailuresRefuse(ProxyCase):
    def refused(self, host="example.com"):
        code, _ = self.socks(host)
        self.assertEqual(code, 4)
        self.assertEqual(self.connections, [])

    def test_upstream_timeout(self):
        self.upstream.mode = "silent"
        self.refused()

    def test_upstream_servfail(self):
        self.upstream.mode = "servfail"
        self.refused()

    def test_upstream_garbage_and_wrong_ids(self):
        for mode in ("garbage", "wrong_id", "wrong_question"):
            with self.subTest(mode=mode):
                self.upstream.mode = mode
                self.refused()

    def test_name_that_does_not_exist(self):
        self.refused("missing.example.com")

    def test_dns_server_stopped(self):
        self.server.stop()
        self.refused()

    def test_dns_server_that_does_not_answer(self):
        with mock.patch.object(self.server, "handle_query", return_value=None):
            self.refused()

    def test_name_with_no_addresses(self):
        # TXT-only style answer: NOERROR but no A/AAAA data
        with mock.patch.object(DNSGuardResolver, "_addresses", return_value=[]):
            self.refused()

    def test_website_that_cannot_be_reached(self):
        def broken(address, port, timeout):
            raise ConnectionRefusedError()

        self.proxy.connect = broken
        self.refused()


class DestinationRules(ProxyCase):
    def assert_not_allowed(self, code, sock):
        self.assertEqual(code, 2)                          # "not allowed by ruleset"
        self.assertEqual(self.connections, [])
        self.assertEqual(self.upstream.seen, [])           # not even a DNS question

    def test_only_ports_80_and_443(self):
        for port in (22, 25, 53, 8080, 8443, 3389, 1):
            with self.subTest(port=port):
                self.assert_not_allowed(*self.socks("example.com", port))

    def test_direct_ip_addresses_are_refused(self):
        for address in ("8.8.8.8", "93.184.216.34", "127.0.0.1", "::1", "2606:4700::1111",
                        "0x7f.1", "[::1]"):
            with self.subTest(address=address, kind="name"):
                self.assert_not_allowed(*self.socks(address))
        with self.subTest(kind="ATYP 1"):
            self.assert_not_allowed(*self.socks(socket.inet_aton("8.8.8.8"), address_type=1))
        with self.subTest(kind="ATYP 4"):
            self.assert_not_allowed(*self.socks(socket.inet_pton(socket.AF_INET6, "2606:4700::1111"),
                                                address_type=4))

    def test_local_and_unusual_names_are_refused(self):
        for host in ("localhost", "foo.localhost", "intranet", "router", "", "a..b.com",
                     "-bad.example.com", "exa mple.com", "exämple.com", "x" * 70 + ".com",
                     "example.123"):
            with self.subTest(host=host):
                if host == "":
                    continue                               # empty names: see malformed tests
                self.assert_not_allowed(*self.socks(host))

    def test_names_that_resolve_to_private_addresses_are_refused(self):
        for address in ("10.0.0.5", "192.168.1.1", "172.16.0.9", "127.0.0.1", "169.254.10.10",
                        "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "192.0.2.10"):
            with self.subTest(address=address):
                self.upstream.ipv4 = address
                code, _ = self.socks("example.com")
                self.assertEqual(code, 2)
                self.assertEqual(self.connections, [])

    def test_one_private_address_among_public_ones_refuses_everything(self):
        self.upstream.ipv6 = "fd00::1"                     # a private IPv6 address
        code, _ = self.socks("example.com")
        self.assertEqual(code, 2)
        self.assertEqual(self.connections, [])

    def test_is_public(self):
        for address in (PUBLIC_V4, "8.8.8.8", PUBLIC_V6, "2001:4860:4860::8888"):
            self.assertTrue(is_public(address), address)
        for address in ("10.1.2.3", "127.0.0.1", "169.254.1.1", "192.168.0.1", "::1", "fe80::1",
                        "fc00::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "2002:7f00:1::1",
                        "ff02::1", "0.0.0.0", "198.51.100.7"):
            self.assertFalse(is_public(address), address)


class MalformedRequests(ProxyCase):
    def open(self):
        sock = raw_socket(self.proxy.port)
        self.addCleanup(sock.close)
        return sock

    def assert_still_works(self):
        self.assertEqual(self.socks("example.com")[0], 0)

    def test_wrong_protocol_version_is_dropped(self):
        for greeting in (b"\x04\x01\x00", b"GET / HTTP/1.1\r\n\r\n", b"\x16\x03\x01\x02\x00"):
            with self.subTest(greeting=greeting):
                sock = self.open()
                sock.sendall(greeting)
                try:
                    self.assertEqual(sock.recv(10), b"")   # closed without an answer
                except ConnectionResetError:
                    pass                                   # Windows may report it as a reset
        self.assert_still_works()

    def test_no_acceptable_login_method(self):
        sock = self.open()
        sock.sendall(b"\x05\x01\x02")                      # only "username/password"
        self.assertEqual(sock.recv(10), b"\x05\xff")
        self.assert_still_works()

    def test_unsupported_commands(self):
        for command in (2, 3, 9):                          # BIND, UDP ASSOCIATE, nonsense
            with self.subTest(command=command):
                code, _ = self.socks("example.com", command=command)
                self.assertEqual(code, 7)
        self.assertEqual(self.connections, [])

    def test_unknown_address_type_and_empty_name(self):
        sock = self.open()
        sock.sendall(b"\x05\x01\x00")
        sock.recv(2)
        sock.sendall(b"\x05\x01\x00\x09" + b"\x00" * 8)
        self.assertEqual(sock.recv(10)[1], 8)
        sock = self.open()
        sock.sendall(b"\x05\x01\x00")
        sock.recv(2)
        sock.sendall(b"\x05\x01\x00\x03\x00\x01\xbb")      # a name of length 0
        self.assertEqual(sock.recv(10)[1], 8)
        self.assert_still_works()

    def test_cut_off_requests_do_not_hurt_the_proxy(self):
        pieces = (b"", b"\x05", b"\x05\x01", b"\x05\x01\x00\x05\x01\x00\x03",
                  b"\x05\x01\x00\x05\x01\x00\x03\x0bexample")
        for piece in pieces:
            with self.subTest(piece=piece):
                sock = self.open()
                sock.sendall(piece)
                sock.close()
        time.sleep(0.2)
        self.assert_still_works()

    def test_random_bytes_do_not_hurt_the_proxy(self):
        import random
        generator = random.Random(7)
        for _ in range(20):
            sock = self.open()
            sock.sendall(bytes(generator.randrange(256) for _ in range(generator.randrange(1, 60))))
            sock.close()
        self.assert_still_works()

    def test_a_silent_client_is_dropped_after_the_handshake_timeout(self):
        with mock.patch.object(browser_proxy, "HANDSHAKE_TIMEOUT", 0.3):
            sock = self.open()
            started = time.monotonic()
            self.assertEqual(sock.recv(10), b"")           # the proxy gave up and closed
            self.assertLess(time.monotonic() - started, 3)


class StartupShutdownAndLimits(ProxyCase):
    def test_listens_on_loopback_only(self):
        self.assertTrue(self.proxy.running)
        self.assertEqual(self.proxy._server.server_address, ("127.0.0.1", self.proxy.port))

    def test_starting_twice_is_harmless(self):
        self.proxy.start()
        self.assertEqual(self.proxy.start_count, 1)

    def test_stop_releases_the_port_and_closes_open_tunnels(self):
        code, sock = self.socks("example.com")
        self.assertEqual(code, 0)
        port = self.proxy.port
        self.proxy.stop()
        self.assertFalse(self.proxy.running)
        with self.assertRaises(OSError):
            raw_socket(port).close()                       # nobody listens any more
        try:
            self.assertEqual(sock.recv(10), b"")           # the open tunnel was ended
        except OSError:
            pass                                           # a reset also counts as ended

    def test_it_can_be_started_again_after_a_stop(self):
        self.proxy.stop()
        self.proxy.stop()                                  # stopping twice is harmless
        self.proxy.start()
        self.assertEqual(self.socks("example.com")[0], 0)

    def test_port_conflict_gives_a_clear_message_and_nothing_runs(self):
        self.proxy.stop()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as other:
            other.bind(("127.0.0.1", self.proxy.port))
            other.listen()
            with self.assertRaises(RuntimeError) as caught:
                self.proxy.start()
        self.assertIn("another program", str(caught.exception))
        self.assertFalse(self.proxy.running)
        self.assertEqual(self.proxy.last_error, str(caught.exception))
        self.proxy.start()                                 # works again once the port is free
        self.assertTrue(self.proxy.running)
        self.assertEqual(self.proxy.last_error, "")

    def test_connection_limit(self):
        self.proxy.stop()
        with mock.patch.object(browser_proxy, "MAX_CONNECTIONS", 2):
            limited = BrowserProxy(self.proxy.resolver, free_port(), connect=self.proxy.connect)
        limited.start()
        self.addCleanup(limited.stop)
        self.proxy = limited
        first, second = self.socks("example.com"), self.socks("example.com")
        self.assertEqual((first[0], second[0]), (0, 0))
        third = raw_socket(limited.port)
        self.addCleanup(third.close)
        third.sendall(b"\x05\x01\x00")
        try:
            self.assertEqual(third.recv(2), b"")           # over the limit: closed at once
        except OSError:
            pass
        first[1].close()
        deadline = time.monotonic() + 3                    # a freed slot can be used again
        while time.monotonic() < deadline:
            try:
                if self.socks("example.com")[0] == 0:
                    return
            except (AssertionError, OSError):
                time.sleep(0.1)
        self.fail("a freed connection slot was not reused")


if __name__ == "__main__":
    unittest.main()

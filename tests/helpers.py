"""Test fixtures: a FAKE upstream resolver and a ready-made DNSGuard server.

Nothing here uses the internet. The fake upstream runs on 127.0.0.1 and can
behave well or badly on purpose.
"""

import random
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dnslib import AAAA, CNAME, MX, QTYPE, RCODE, RD, RR, TXT, A, DNSRecord  # noqa: E402

from dnsguard import config, dns_client  # noqa: E402
from dnsguard.database import QueryLog  # noqa: E402
from dnsguard.dns_server import DNSServer  # noqa: E402
from dnsguard.domains import DomainStore  # noqa: E402

FAKE_IPV4 = "198.51.100.7"       # documentation-only addresses
FAKE_IPV6 = "2001:db8::7"


def free_port():
    """A port that is free for BOTH UDP and TCP. (Windows reserves some port
    ranges separately for each, so checking only one is not enough.)"""
    for _ in range(200):
        port = random.randint(20000, 45000)
        try:
            for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
                with socket.socket(family, socket.SOCK_DGRAM) as udp, \
                        socket.socket(family, socket.SOCK_STREAM) as tcp:
                    udp.bind((host, port))
                    tcp.bind((host, port))
            return port
        except OSError:
            continue
    raise RuntimeError("No free test port found.")


class FakeUpstream:
    """modes: ok, silent, garbage, wrong_id, wrong_question, spoof_then_ok,
              servfail, refused, truncate (UDP only), truncate_always"""

    def __init__(self):
        self.mode = "ok"
        self.ipv4 = FAKE_IPV4          # what A and AAAA questions get answered with
        self.ipv6 = FAKE_IPV6
        self.cnames = {}               # name -> alias target ("www.x" is an alias of "x")
        self.cname_only = set()        # aliases whose answer does NOT include the target
        self.seen = []                 # (protocol, name, type) of every query
        fake = self

        class UDP(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                for reply in fake.replies(data, "UDP"):
                    sock.sendto(reply, self.client_address)
                    time.sleep(0.02)

        class TCP(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(3)
                stream = self.request.makefile("rb")
                length = struct.unpack("!H", stream.read(2))[0]
                for reply in fake.replies(stream.read(length), "TCP")[-1:]:
                    self.request.sendall(struct.pack("!H", len(reply)) + reply)

        self.port = free_port()
        address = ("127.0.0.1", self.port)
        self.servers = [socketserver.ThreadingUDPServer(address, UDP),
                        socketserver.ThreadingTCPServer(address, TCP)]
        for server in self.servers:
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()

    def close(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()

    def replies(self, data, protocol):
        request = DNSRecord.parse(data)
        name = str(request.q.qname).rstrip(".").lower()
        qtype = request.q.qtype
        self.seen.append((protocol, name, str(QTYPE.get(qtype))))
        reply = request.reply()
        if name.startswith("missing."):
            reply.header.rcode = RCODE.NXDOMAIN
        elif name.startswith("big."):  # about 1,500 bytes: too big for plain UDP
            for number in range(15):
                reply.add_answer(RR(request.q.qname, QTYPE.TXT, ttl=60,
                                    rdata=TXT(f"{number:02d}-" + "x" * 80)))
        elif name in self.cnames:
            target = self.cnames[name]
            reply.add_answer(RR(request.q.qname, QTYPE.CNAME, ttl=60, rdata=CNAME(target)))
            addresses = {QTYPE.A: A(self.ipv4), QTYPE.AAAA: AAAA(self.ipv6)}
            if name not in self.cname_only and qtype in addresses:
                reply.add_answer(RR(target, qtype, ttl=60, rdata=addresses[qtype]))
        else:
            data_by_type = {
                QTYPE.A: A(self.ipv4), QTYPE.AAAA: AAAA(self.ipv6),
                QTYPE.MX: MX("mail.example.com", 10), QTYPE.TXT: TXT("fixture text"),
                QTYPE.CNAME: CNAME("alias.example.com"),
                65280: RD(b"\x01\x02\x03"),          # a type dnslib does not know
            }
            if qtype in data_by_type:
                reply.add_answer(RR(request.q.qname, qtype, ttl=60, rdata=data_by_type[qtype]))

        mode = self.mode
        if mode == "silent":
            return []
        if mode == "garbage":
            return [data[:2] + b"\x81\x80\x00\x01\xff\xff"]
        if mode == "wrong_id":
            reply.header.id = (reply.header.id + 1) % 65536
        if mode == "wrong_question":
            wrong = DNSRecord.question("other.example", "A")
            wrong.header.id = request.header.id
            return [wrong.reply().pack()]
        if mode == "spoof_then_ok":
            good = reply.pack()
            bad = bytearray(good)
            bad[0] ^= 0xFF                           # wrong transaction ID
            return [bytes(bad), good]
        if mode == "servfail":
            reply.header.rcode, reply.rr = RCODE.SERVFAIL, []
        if mode == "refused":
            reply.header.rcode, reply.rr = RCODE.REFUSED, []
        if (mode == "truncate" and protocol == "UDP") or mode == "truncate_always":
            reply.rr = []
            reply.header.tc = 1
        return [reply.pack()]


class DNSGuardTestCase(unittest.TestCase):
    """Starts a real DNSGuard server on a random local port for each test."""

    timeout = 0.5

    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.upstream = FakeUpstream()
        self.addCleanup(self.upstream.close)
        self.store = DomainStore(self.folder / "lists.json")
        self.log = QueryLog(self.folder / "queries.db")
        self.settings = {**config.DEFAULTS, "upstream_server": "127.0.0.1",
                         "proxy_port": free_port(),
                         "upstream_port": self.upstream.port,
                         "upstream_timeout": self.timeout}
        self.server = DNSServer(self.store, self.log,
                                {**self.settings, "dns_port": free_port()})
        self.server.start()
        self.addCleanup(self.server.stop)

    def ask(self, domain, qtype="A", protocol="UDP"):
        """Send a real DNS packet to the server's socket."""
        reply = dns_client.query(DNSRecord.question(domain, qtype),
                                 "127.0.0.1", self.server.port, protocol, 5)
        return reply["record"]

    def send_raw(self, data, timeout=1.0):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(data, ("127.0.0.1", self.server.port))
            try:
                return sock.recv(4096)
            except socket.timeout:
                return None

    def rows(self):
        return self.log.history(limit=500)[1]       # newest first

    def wait_for_rows(self, count):
        deadline = time.monotonic() + 3
        while len(self.rows()) < count and time.monotonic() < deadline:
            time.sleep(0.02)
        return self.rows()


def rcode_name(record):
    return str(RCODE.get(record.header.rcode))

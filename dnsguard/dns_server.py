"""The DNS server: receive -> check the lists -> block or forward -> log."""

import errno
import ipaddress
import re
import secrets
import socket
import socketserver
import struct
import sys
import threading
import time
from datetime import datetime

from dnslib import AAAA, CLASS, EDNS0, OPCODE, QTYPE, RCODE, RR, TXT, A, DNSHeader, DNSRecord

from . import config, dns_client

# Names ending like this are used to PROVE that a lookup really reaches DNSGuard
# (for example from the protected browser). Only DNSGuard answers them, with the
# reserved documentation address below. The blacklist and whitelist do not apply.
CHECK_SUFFIX = ".verify.dnsguard.test"
CHECK_IPV4 = "192.0.2.53"
BROWSER_CHECK_NAME = re.compile(r"^browser-[0-9a-f]{12}" + re.escape(CHECK_SUFFIX) + "$")


def new_check_name():
    """A random, never-used name for one connection check."""
    return f"browser-{secrets.token_hex(6)}{CHECK_SUFFIX}"

# A built-in practice name. ".test" is reserved (RFC 6761): it never exists on
# the real internet, and the addresses below are reserved for documentation.
OFFLINE_DOMAIN = "offline-demo.dnsguard.test"
OFFLINE_IPV4 = "192.0.2.10"
OFFLINE_IPV6 = "2001:db8::10"
OFFLINE_TEXT = "DNSGuard OFFLINE TEST RECORD - not a real internet lookup"

SOURCE_BLOCK = "DNSGuard sinkhole"
SOURCE_OFFLINE = "Local OFFLINE TEST record"
SOURCE_UPSTREAM = "Upstream resolver"
SOURCE_ERROR = "DNSGuard error"
ALLOWED_BUILTIN = "Allowed: built-in exception"   # history label for the two internal names
SOURCE_CHECK = "Connection check"   # DNSGuard's own proof-of-delivery lookups


def name_to_text(labels):
    """Convert the labels in a packet into lowercase text.
    Unusual bytes are written as \\ddd so they cannot disguise a name."""
    return ".".join(
        "".join(chr(b) if 33 <= b <= 126 and b not in (46, 92) else f"\\{b:03d}"
                for b in label)
        for label in labels
    ).lower() or "."


def header_only_reply(data, rcode):
    """A minimal error reply for a packet we could not fully understand."""
    query_id, flags = struct.unpack("!HH", data[:4])
    # Set "this is a reply" and "recursion available"; keep opcode and RD.
    reply_flags = 0x8000 | (flags & 0x7900) | 0x0080 | rcode
    return struct.pack("!HHHHHH", query_id, reply_flags, 0, 0, 0, 0)


def make_reply(request, rcode):
    """Start a reply that DNSGuard writes itself (not from upstream)."""
    reply = DNSRecord(
        DNSHeader(id=request.header.id, qr=1, ra=1, rd=request.header.rd),
        q=request.q if request.questions else None)
    reply.header.rcode = rcode
    if any(extra.rtype == QTYPE.OPT for extra in request.ar):
        reply.add_ar(EDNS0(udp_len=1232))        # the client used EDNS, so we do too
    return reply


def udp_size_limit(request):
    """Largest UDP reply the client can receive (512 bytes unless EDNS says more)."""
    for extra in request.ar:
        if extra.rtype == QTYPE.OPT:
            return min(max(extra.rclass, 512), 4096)
    return 512


def is_loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _open_sockets(host, port):
    """Open a UDP and a TCP server on one loopback address, or neither."""
    if not is_loopback(host):
        raise RuntimeError("DNSGuard only listens on this computer.")
    udp = _UDPServer((host, port), _UDPHandler)
    try:
        tcp = _TCPServer((host, udp.server_address[1]), _TCPHandler)
    except OSError:
        udp.server_close()
        raise
    return [udp, tcp]


class DNSServer:
    """UDP and TCP servers on this computer only (127.0.0.1, default port 53535)."""

    def __init__(self, store, query_log, settings):
        self.store = store
        self.query_log = query_log
        self.settings = dict(settings)
        self.last_error = ""
        self.port = None
        self.addresses = []                      # where we are really listening
        self.start_count = 0                     # changes after every restart
        self._servers = []
        self._threads = []
        self._lock = threading.Lock()

    @property
    def running(self):
        return bool(self._servers)

    def decision_for(self, domain):
        """THE place where the filtering engine is asked, with the current policy. The
        DNS server, the proxy and the dashboard all use it, so they cannot disagree."""
        return self.store.check(domain, self.settings.get("policy", config.POLICY_ALLOW))

    def permits(self, domain):
        return not self.decision_for(domain)["blocked"]

    def listen_target(self):
        """The address list and port the server listens on."""
        return [self.settings["listen_address"]], self.settings["dns_port"]

    # ----- start and stop ---------------------------------------------------
    def start(self):
        with self._lock:
            if self.running:
                return
            hosts, port = self.listen_target()
            try:
                servers = _open_sockets(hosts[0], port)
                addresses = list(hosts)
            except OSError as error:
                self.last_error = self._explain_bind_error(error, port)
                raise RuntimeError(self.last_error)
            except RuntimeError as error:
                self.last_error = str(error)
                raise
            actual_port = servers[0].server_address[1]
            for server in servers:
                server.dns = self
                thread = threading.Thread(target=server.serve_forever,
                                          kwargs={"poll_interval": 0.1}, daemon=True)
                thread.start()
                self._threads.append(thread)
            self._servers = servers
            self.addresses = addresses
            self.port = actual_port
            self.start_count += 1
            self.last_error = ""

    def stop(self):
        with self._lock:
            for server in self._servers:
                server.shutdown()          # stop accepting new requests
                server.server_close()      # release the port
            for thread in self._threads:
                thread.join(timeout=2)
            self._servers, self._threads, self.port = [], [], None
            self.addresses = []
            self.last_error = ""

    @staticmethod
    def _explain_bind_error(error, port):
        code = getattr(error, "winerror", None) or error.errno
        advice = "Close that program, or choose another DNS port in Settings."
        if code in (errno.EADDRINUSE, 10048):
            return (f"Port {port} is already used by another program (or another copy of "
                    f"DNSGuard). {advice}")
        if code in (errno.EACCES, 10013):
            return (f"Windows does not allow DNSGuard to use port {port} (it is reserved "
                    f"or in use). {advice}")
        return f"Could not start the DNS server on port {port}: {error}"

    # ----- handling one request ---------------------------------------------
    def handle_query(self, data, client, protocol):
        """Take the raw request bytes and return the raw reply bytes (or None)."""
        started = time.perf_counter()
        if len(data) >= 3 and data[2] & 0x80:
            return None          # it is a response, not a request: never answer it

        def record(domain, qtype, status, rcode, source, reason, decision=""):
            try:
                self.query_log.add({
                    "timestamp": datetime.now().isoformat(sep=" ", timespec="milliseconds"),
                    "client_ip": client[0], "client_port": client[1],
                    "query_id": int.from_bytes(data[:2], "big"),
                    "protocol": protocol, "domain": domain[:1100], "qtype": qtype,
                    "status": status, "rcode": rcode, "source": source, "reason": reason,
                    "response_ms": round((time.perf_counter() - started) * 1000, 2),
                    "decision": decision,
                })
            except Exception as error:       # a log problem must not stop DNS
                print(f"Warning: could not save a query to the history: {error}",
                      file=sys.stderr)

        # Step 1: decode the packet.
        try:
            if len(data) < 12:
                raise ValueError("too short")
            request = DNSRecord.parse(data)
        except Exception:                    # any bad input, never a crash
            record("(malformed packet)", "-", "failed",
                   "FORMERR" if len(data) >= 12 else "NO REPLY", SOURCE_ERROR,
                   "Malformed DNS packet")
            return header_only_reply(data, RCODE.FORMERR) if len(data) >= 12 else None

        # Step 2: only ordinary single-question internet queries are supported.
        domain = name_to_text(request.q.qname.label) if request.questions else "(none)"
        qtype = str(QTYPE.get(request.q.qtype)) if request.questions else "-"
        problem = None
        if request.header.opcode != OPCODE.QUERY:
            problem = (RCODE.NOTIMP, "Only standard DNS queries are supported")
        elif len(request.questions) != 1:
            problem = (RCODE.FORMERR, "A query must contain exactly one question")
        elif request.q.qclass != CLASS.IN:
            problem = (RCODE.REFUSED, "Only the Internet (IN) class is supported")
        elif request.q.qtype in (QTYPE.AXFR, 251):       # 251 = IXFR
            problem = (RCODE.REFUSED, "Zone transfers are not supported")
        if problem:
            record(domain, qtype, "failed", RCODE.get(problem[0]), SOURCE_ERROR, problem[1])
            return header_only_reply(data, problem[0])

        # Step 3: check the lists and the policy, then block, answer locally, or forward.
        label = ""
        try:
            # The policy is read once per request, so a change on the dashboard
            # applies to the next request without restarting anything.
            decision = self.decision_for(domain)
            reason, label = decision["reason"], decision["decision"]
            if domain.endswith(CHECK_SUFFIX):    # reserved: lists and policy do not apply
                status, source = "allowed", SOURCE_CHECK
                response, rcode = self._check_answer(request).pack(), "NOERROR"
                reason = "Proof that a lookup reached DNSGuard (reserved .test name)"
                label = ALLOWED_BUILTIN
            elif decision["blocked"]:           # blacklist hit, or Default Deny
                status, source = "blocked", SOURCE_BLOCK
                reply = make_reply(request, RCODE.NXDOMAIN)  # "no such domain"
                response, rcode = reply.pack(), "NXDOMAIN"
            elif domain == OFFLINE_DOMAIN:
                status, source = "allowed", SOURCE_OFFLINE
                response, rcode = self._offline_answer(request).pack(), "NOERROR"
                reason += " | Offline test record, not an internet lookup"
            else:
                status, source = "allowed", SOURCE_UPSTREAM
                response, rcode, failure = self._forward(request, data)
                if failure:
                    status, source = "failed", SOURCE_ERROR
                    reason = f"Upstream failure: {failure}"

            # Step 4: a UDP reply that is too big is replaced by a "truncated"
            # notice, which tells the client to ask again using TCP.
            if protocol == "UDP" and len(response) > udp_size_limit(request):
                short = make_reply(request, getattr(RCODE, rcode))
                short.header.tc = 1
                response = short.pack()
                reason += " | Reply too large for UDP, client told to retry with TCP"
        except Exception as error:
            print(f"Warning: error while handling {domain}: {error!r}", file=sys.stderr)
            status, source, rcode = "failed", SOURCE_ERROR, "SERVFAIL"
            reason = "Internal error while handling the request"
            response = header_only_reply(data, RCODE.SERVFAIL)

        # Step 5: log BEFORE replying, so the history is ready when the reply arrives.
        record(domain, qtype, status, rcode, source, reason, label)
        return response

    def _forward(self, request, data):
        """Ask the upstream resolver. Returns (reply_bytes, rcode, failure_text)."""
        # A fresh random ID makes it harder for anyone to fake the upstream reply.
        upstream_id = secrets.randbelow(65536)
        packet = upstream_id.to_bytes(2, "big") + data[2:]
        expected = DNSRecord(DNSHeader(id=upstream_id), q=request.q)
        failure = None
        try:
            answer = dns_client.query(
                expected, self.settings["upstream_server"], self.settings["upstream_port"],
                "UDP", self.settings["upstream_timeout"], packet)
            code = answer["record"].header.rcode
            # NOERROR and NXDOMAIN are real answers. NXDOMAIN from upstream just
            # means the name does not exist - it is NOT a DNSGuard block.
            if code in (RCODE.NOERROR, RCODE.NXDOMAIN):
                # Pass the answer on unchanged, but with the client's own ID.
                return data[:2] + answer["data"][2:], str(RCODE.get(code)), None
            failure = f"upstream replied with error {RCODE.get(code)}"
        except dns_client.DNSClientError as error:
            failure = str(error)
        return make_reply(request, RCODE.SERVFAIL).pack(), "SERVFAIL", failure

    @staticmethod
    def _check_answer(request):
        reply = make_reply(request, RCODE.NOERROR)
        reply.header.aa = 1
        if request.q.qtype == QTYPE.A:
            reply.add_answer(RR(request.q.qname, QTYPE.A, ttl=0, rdata=A(CHECK_IPV4)))
        return reply

    @staticmethod
    def _offline_answer(request):
        reply = make_reply(request, RCODE.NOERROR)
        reply.header.aa = 1
        records = {QTYPE.A: A(OFFLINE_IPV4), QTYPE.AAAA: AAAA(OFFLINE_IPV6),
                   QTYPE.TXT: TXT(OFFLINE_TEXT)}
        if request.q.qtype in records:       # other types: no data, still NOERROR
            reply.add_answer(RR(request.q.qname, request.q.qtype, ttl=0,
                                rdata=records[request.q.qtype]))
        return reply


# ----- network plumbing (Python's standard "socketserver" module) -------------
class _LocalServer:
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = False

    def server_bind(self):
        # Windows only: stop other programs from sharing our port.
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request, client_address):
        error = sys.exc_info()[1]
        if not isinstance(error, OSError):   # network disconnects are normal
            print(f"Warning: DNS request from {client_address} failed: {error!r}",
                  file=sys.stderr)


class _UDPServer(_LocalServer, socketserver.ThreadingUDPServer):
    max_packet_size = 65535


class _TCPServer(_LocalServer, socketserver.ThreadingTCPServer):
    request_queue_size = 32


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        response = self.server.dns.handle_query(data, self.client_address, "UDP")
        if response:
            sock.sendto(response, self.client_address)


class _TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)           # do not wait forever for a client
        for _ in range(20):                  # a few queries per connection
            prefix = self._read(2)
            if prefix is None:
                return
            data = self._read(struct.unpack("!H", prefix)[0])
            if not data or not self.server.dns.running:
                return
            response = self.server.dns.handle_query(data, self.client_address, "TCP")
            if not response:
                return
            self.request.sendall(struct.pack("!H", len(response)) + response)

    def _read(self, length):
        data = b""
        while len(data) < length:
            chunk = self.request.recv(length - len(data))
            if not chunk:
                return None
            data += chunk
        return data

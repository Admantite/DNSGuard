"""A small SOCKS5 proxy so that ONE browser can use DNSGuard.

How it works (the whole idea in five lines):
  1. The protected browser wants example.com, so it asks this proxy:
     "please connect me to example.com port 443" (SOCKS5 CONNECT).
  2. The proxy looks the name up by sending REAL DNS packets to DNSGuard's own
     DNS server. DNSGuard applies the whitelist and blacklist as usual.
  3. If DNSGuard says "no such domain" (blocked), or fails, the proxy refuses.
     It NEVER falls back to Windows DNS or to a public resolver.
  4. Otherwise the proxy connects to the numeric IP address that DNSGuard gave
     and copies bytes in both directions. HTTPS stays encrypted end to end: the
     proxy cannot read it and does not try to.
  5. Only public web destinations are allowed: ports 80 and 443, real host names
     (no IP addresses), and only public IP addresses (no 192.168.x.x, 127.x.x.x ...).

The proxy listens on 127.0.0.1 only, so other computers cannot use it.
"""

import ipaddress
import re
import select
import socket
import socketserver
import struct
import threading
import time
from collections import OrderedDict

from dnslib import QTYPE, RCODE, DNSRecord

from . import dns_client
from .database import ORIGIN_BROWSER

ALLOWED_PORTS = (80, 443)
MAX_CONNECTIONS = 100        # at most this many browser connections at once
HANDSHAKE_TIMEOUT = 10       # seconds the browser has to finish the SOCKS5 greeting
CONNECT_TIMEOUT = 8          # seconds to reach the website
IDLE_TIMEOUT = 300           # a quiet connection is closed after 5 minutes
FINISHED_TIMEOUT = 10        # once ONE side has finished, the other gets only this long
MAX_ALIAS_STEPS = 8          # how many CNAME aliases we follow
MAX_ADDRESSES = 4            # how many addresses we try per connection
REMEMBERED_NAMES = 1000      # how many recently resolved names are kept for the dashboard

# SOCKS5 reply codes (RFC 1928)
OK, FAILURE, NOT_ALLOWED, HOST_UNREACHABLE, REFUSED, BAD_COMMAND, BAD_ADDRESS_TYPE = (
    0, 1, 2, 4, 5, 7, 8)

HOSTNAME = re.compile(
    r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


class Refused(Exception):
    """The proxy will not connect. `code` is the SOCKS5 reply code to send."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


# ----- rules: which destinations are allowed ----------------------------------
def check_host_and_port(host, port):
    """Allow only ordinary public web destinations. Returns the clean host name."""
    if port not in ALLOWED_PORTS:
        raise Refused(NOT_ALLOWED, f"port {port} is not allowed (only 80 and 443)")
    host = host.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise Refused(NOT_ALLOWED, "direct IP addresses are not allowed")
    if (not HOSTNAME.match(host) or host == "localhost" or host.endswith(".localhost")
            or host.rsplit(".", 1)[-1].isdigit()):
        raise Refused(NOT_ALLOWED, "that is not an ordinary public website name")
    return host


def is_public(address):
    """True only for addresses that belong on the public internet."""
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        embedded = ip.ipv4_mapped or ip.sixtofour    # an IPv4 address hidden inside
        if embedded is not None:
            return is_public(str(embedded))
    return ip.is_global and not ip.is_multicast


# ----- looking names up through DNSGuard -----------------------------------------
class ResolveError(Exception):
    """DNSGuard did not give a usable address (blocked, missing, failed, timed out)."""


class DNSGuardResolver:
    """Resolves names ONLY by sending DNS packets to DNSGuard's own listening socket."""

    def __init__(self, dns_server, query_log):
        self.dns_server = dns_server
        self.query_log = query_log
        self._recent = OrderedDict()       # name -> addresses of the latest answer
        self._recent_lock = threading.Lock()

    def resolve(self, hostname):
        """Returns a list of IP address strings (IPv4 first). Any problem raises
        ResolveError, so a blocked or broken lookup can never become a connection."""
        addresses = self._addresses(hostname, "A") + self._addresses(hostname, "AAAA")
        if not addresses:
            raise ResolveError("DNSGuard returned no address for this name")
        with self._recent_lock:            # only for the Live Domain Monitor display
            self._recent[hostname] = addresses
            self._recent.move_to_end(hostname)
            while len(self._recent) > REMEMBERED_NAMES:
                self._recent.popitem(last=False)
        return addresses

    def recent_addresses(self, hostname):
        """The addresses DNSGuard gave for this name last time (empty if unknown)."""
        with self._recent_lock:
            return list(self._recent.get(hostname, []))

    def _ask(self, name, qtype):
        server = self.dns_server
        if not server.running:
            raise ResolveError("the DNSGuard DNS server is stopped")
        packet = DNSRecord.question(name, qtype)
        timeout = server.settings["upstream_timeout"] * 2 + 2
        before = self.query_log.last_id()
        try:
            reply = dns_client.query(packet, server.addresses[0], server.port, "UDP", timeout)
        except dns_client.DNSClientError as error:
            raise ResolveError(f"no usable DNS answer ({error})")
        # Tell the history that this real query came from the browser.
        self.query_log.label_origin(before, reply["local_port"], packet.header.id,
                                    reply["protocol"], ORIGIN_BROWSER)
        code = reply["record"].header.rcode
        if code == RCODE.NXDOMAIN:
            raise ResolveError("DNSGuard answered NXDOMAIN (blocked, or the name does not exist)")
        if code != RCODE.NOERROR:
            raise ResolveError(f"DNSGuard answered {RCODE.get(code)}")
        return reply["record"]

    def _addresses(self, name, qtype):
        """The A or AAAA addresses of `name`, following CNAME aliases."""
        wanted = QTYPE.A if qtype == "A" else QTYPE.AAAA
        for _ in range(MAX_ALIAS_STEPS):
            record = self._ask(name, qtype)
            current, hops = name, 0
            while hops < MAX_ALIAS_STEPS:          # walk the alias chain inside the answer
                alias = next((str(rr.rdata.label).rstrip(".").lower() for rr in record.rr
                              if rr.rtype == QTYPE.CNAME
                              and str(rr.rname).rstrip(".").lower() == current), None)
                if alias is None:
                    break
                current, hops = alias, hops + 1
            # Only addresses that belong to the END of the chain count.
            found = [str(rr.rdata) for rr in record.rr
                     if rr.rtype == wanted and str(rr.rname).rstrip(".").lower() == current]
            if found or current == name:
                return found       # (no addresses and no alias = "no data", which is fine)
            name = current         # the resolver stopped at an alias: ask for its target
        raise ResolveError("too many CNAME aliases")


# ----- the proxy itself -------------------------------------------------------------
def connect_to_ip(address, port, timeout):
    """Connect to a NUMERIC address. No name lookup happens here."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((address, port))
    except OSError:
        sock.close()
        raise
    return sock


def read_exactly(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("the browser closed the connection")
        data += chunk
    return data


def reply(sock, code):
    """A SOCKS5 reply: version 5, code, reserved 0, address type IPv4, 0.0.0.0, port 0."""
    sock.sendall(struct.pack("!BBBB4sH", 5, code, 0, 1, b"\0\0\0\0", 0))


def copy_both_ways(first, second):
    """Copy bytes between the browser and the website until both sides are finished."""
    partner = {first: second, second: first}
    while partner:
        # A browser that is closed (or crashed) looks like "one side finished". The
        # website's side must not linger for minutes, so it gets a short grace period.
        wait = IDLE_TIMEOUT if len(partner) == 2 else FINISHED_TIMEOUT
        ready, _, _ = select.select(list(partner), [], [], wait)
        if not ready:
            return                                   # nothing happened for too long
        for sock in ready:
            data = sock.recv(65536)
            other = partner[sock]
            if data:
                other.sendall(data)
            else:                                    # this side has finished sending
                try:
                    other.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                del partner[sock]


class Tunnel:
    """One open connection through the proxy: browser <-> website."""

    def __init__(self, number, host, address, port, client, remote):
        self.number = number
        self.host = host                  # the NAME the browser asked for
        self.address = address            # the numeric address we connected to
        self.port = port
        self.since = time.time()
        self.client = client
        self.remote = remote
        self.ended = ""                   # why DNSGuard ended it, if it did

    def end(self, reason):
        """Close BOTH sides. shutdown() wakes the thread that copies the bytes, and that
        thread then closes the sockets itself (so nothing is closed twice)."""
        self.ended = reason
        for sock in (self.client, self.remote):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        proxy = self.server.proxy
        client = self.request
        if not proxy._slots.acquire(blocking=False):      # too many connections
            return
        proxy._track(client, True)
        remote = tunnel = None
        try:
            client.settimeout(HANDSHAKE_TIMEOUT)
            host, port = self.read_request(client)
            remote, tunnel = proxy.open_connection(host, port, client)   # raises Refused
            reply(client, OK)
            client.settimeout(IDLE_TIMEOUT)
            remote.settimeout(IDLE_TIMEOUT)
            copy_both_ways(client, remote)
        except Refused as refusal:
            proxy.refused += 1
            try:
                reply(client, refusal.code)
                client.shutdown(socket.SHUT_WR)       # "that is all from me"
                client.settimeout(0.5)
                while client.recv(1024):              # read what is left, so that Windows
                    pass                              # does not reset the connection
            except OSError:
                pass
        except (OSError, ValueError, struct.error):
            pass                      # the browser went away or sent nonsense: just close
        finally:
            if tunnel is not None:
                proxy._forget(tunnel)
            if remote is not None:
                remote.close()
            proxy._track(client, False)
            client.close()
            proxy._slots.release()

    @staticmethod
    def read_request(client):
        """Read the SOCKS5 greeting and the CONNECT request. Returns (host, port)."""
        version, method_count = read_exactly(client, 2)
        if version != 5:
            raise ValueError("not SOCKS5")
        methods = read_exactly(client, method_count)
        if 0 not in methods:                  # we only offer "no password"
            client.sendall(b"\x05\xff")
            raise ValueError("no acceptable method")
        client.sendall(b"\x05\x00")

        version, command, _, address_type = read_exactly(client, 4)
        if version != 5:
            raise ValueError("not SOCKS5")
        if command != 1:                      # 1 = CONNECT, the only one we support
            raise Refused(BAD_COMMAND, "only CONNECT is supported")
        if address_type == 3:                 # a host NAME (what the browser sends)
            length = read_exactly(client, 1)[0]
            if length == 0:
                raise Refused(BAD_ADDRESS_TYPE, "empty host name")
            host = read_exactly(client, length).decode("ascii", "replace")
        elif address_type in (1, 4):          # a numeric address: not allowed
            read_exactly(client, 4 if address_type == 1 else 16)
            read_exactly(client, 2)
            raise Refused(NOT_ALLOWED, "direct IP addresses are not allowed")
        else:
            raise Refused(BAD_ADDRESS_TYPE, "unknown address type")
        port = struct.unpack("!H", read_exactly(client, 2))[0]
        return host, port


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 64

    def server_bind(self):
        # Windows only: stop other programs from sharing our port.
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request, client_address):
        pass                              # a dropped connection is normal for a proxy


class BrowserProxy:
    """The SOCKS5 proxy on 127.0.0.1. Use start() and stop()."""

    def __init__(self, resolver, port, connect=connect_to_ip, permit=None):
        self.resolver = resolver
        self.port = port
        self.connect = connect            # tests replace this to avoid real websites
        self.permit = permit              # permit(name) -> True/False: asks the DNS engine
        self.terminated = 0               # connections that DNSGuard ended itself
        self._tunnels = {}                # number -> Tunnel (the registry of open connections)
        self._registry = threading.Lock() # guards the registry AND every permit() decision
        self._next_number = 0
        self.last_error = ""
        self.refused = 0                  # how many connections were refused
        self.start_count = 0
        self._server = None
        self._thread = None
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._open = set()
        self._lock = threading.Lock()
        self._open_lock = threading.Lock()

    @property
    def running(self):
        return self._server is not None

    def start(self):
        with self._lock:
            if self._server is not None:
                return
            try:
                server = _Server(("127.0.0.1", self.port), _Handler)
            except OSError as error:
                self.last_error = (f"The browser proxy could not use port {self.port}: another "
                                   f"program is probably using it. Close that program, or "
                                   f"choose another proxy port in config.json. ({error.strerror})")
                raise RuntimeError(self.last_error)
            server.proxy = self
            self._thread = threading.Thread(target=server.serve_forever,
                                            kwargs={"poll_interval": 0.1}, daemon=True)
            self._thread.start()
            self._server = server
            self.start_count += 1
            self.last_error = ""

    def stop(self):
        with self._lock:
            server, self._server = self._server, None
            if server is None:
                return
            server.shutdown()             # stop accepting new connections
            server.server_close()         # release the port
            self._thread.join(timeout=2)
            with self._open_lock:
                for sock in list(self._open):
                    try:
                        sock.close()      # end the connections that are still open
                    except OSError:
                        pass

    # ----- used by the connection handler ------------------------------------
    def _track(self, sock, add):
        with self._open_lock:
            (self._open.add if add else self._open.discard)(sock)

    def open_connection(self, host, port, client=None):
        """Apply the rules, look the name up through DNSGuard, connect to the number,
        and put the new connection in the registry. Returns (remote socket, Tunnel)."""
        host = check_host_and_port(host, port)
        try:
            addresses = self.resolver.resolve(host)
        except ResolveError as error:
            raise Refused(HOST_UNREACHABLE, str(error))
        if not all(is_public(address) for address in addresses):
            raise Refused(NOT_ALLOWED, "DNSGuard returned a private or reserved address")
        for address in addresses[:MAX_ADDRESSES]:
            try:
                remote = self.connect(address, port, CONNECT_TIMEOUT)
            except OSError:
                continue                  # try the next address
            try:
                return remote, self._register(host, address, port, client, remote)
            except Refused:
                remote.close()
                raise
        raise Refused(HOST_UNREACHABLE, "the website could not be reached")

    # ----- the registry of open connections -----------------------------------
    def _allowed_now(self, host):
        return self.permit is None or self.permit(host)

    def _register(self, host, address, port, client, remote):
        """Add a connection. The rules are asked AGAIN here, under the same lock that
        enforce() uses, so a rule change that happened while this connection was being
        set up cannot let it slip through: either enforce() sees it, or this check does."""
        with self._registry:
            if not self._allowed_now(host):
                raise Refused(HOST_UNREACHABLE, "the rules changed: this name is now blocked")
            self._next_number += 1
            tunnel = Tunnel(self._next_number, host, address, port, client, remote)
            self._tunnels[tunnel.number] = tunnel
            return tunnel

    def _forget(self, tunnel):
        with self._registry:
            self._tunnels.pop(tunnel.number, None)

    def enforce(self):
        """Call this AFTER any change to the filtering rules. Every open connection
        is checked again with the normal rules; the ones that are no longer allowed are
        closed on both sides. Returns how many were closed."""
        closed = 0
        with self._registry:
            for tunnel in list(self._tunnels.values()):
                if not tunnel.ended and not self._allowed_now(tunnel.host):
                    tunnel.end("closed by DNSGuard: the rules now block this name")
                    closed += 1
            self.terminated += closed
        return closed

    def disconnect(self, host):
        """Close every open connection to one name (the rules are not changed)."""
        host = host.lower().rstrip(".")
        closed = 0
        with self._registry:
            for tunnel in list(self._tunnels.values()):
                if tunnel.host == host and not tunnel.ended:
                    tunnel.end("closed by DNSGuard: disconnected from the dashboard")
                    closed += 1
            self.terminated += closed
        return closed

    def connections(self):
        """A snapshot of the open connections, for the dashboard."""
        with self._registry:
            return [{"host": t.host, "address": t.address, "port": t.port, "since": t.since}
                    for t in self._tunnels.values() if not t.ended]

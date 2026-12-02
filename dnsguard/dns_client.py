"""Sends real DNS packets over UDP or TCP and checks the replies.

Used in three places: forwarding to the upstream resolver, the dashboard's
Test Domain button, and the test_dns.py command-line tool.
"""

import socket
import struct
import time

from dnslib import DNSRecord


class DNSClientError(Exception):
    """No trustworthy DNS answer was received."""


def labels_lower(name):
    return tuple(label.lower() for label in name.label)


def check_response(request, data):
    """Make sure a reply really answers our question.

    Returns (record, truncated). A truncated reply returns (None, True)
    because it is incomplete and must be requested again over TCP.
    """
    if len(data) < 12:
        raise DNSClientError("invalid response (too short)")
    reply_id, flags = struct.unpack("!HH", data[:4])
    if reply_id != request.header.id:
        raise DNSClientError("invalid response (transaction ID does not match)")
    if not flags & 0x8000:                       # QR bit: 1 means "response"
        raise DNSClientError("invalid response (packet is not a reply)")
    if flags & 0x0200:                           # TC bit: "truncated"
        return None, True
    try:
        record = DNSRecord.parse(data)
    except Exception:
        raise DNSClientError("invalid response (could not be decoded)")
    if (len(record.questions) != 1
            or labels_lower(record.q.qname) != labels_lower(request.q.qname)
            or record.q.qtype != request.q.qtype
            or record.q.qclass != request.q.qclass):
        raise DNSClientError("invalid response (answers a different question)")
    return record, False


def _address_family(server):
    return socket.AF_INET6 if ":" in server else socket.AF_INET


def _udp_exchange(request, packet, server, port, timeout):
    deadline = time.monotonic() + timeout
    problem = "timed out (no reply)"
    with socket.socket(_address_family(server), socket.SOCK_DGRAM) as sock:
        # connect() makes the system accept replies only from this server.
        sock.connect((server, port))
        local_port = sock.getsockname()[1]
        sock.send(packet)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DNSClientError(problem)
            sock.settimeout(remaining)
            try:
                data = sock.recv(65535)
            except socket.timeout:
                raise DNSClientError(problem)
            try:
                record, truncated = check_response(request, data)
            except DNSClientError as error:
                problem = str(error)             # ignore bad packet, keep waiting
                continue
            return data, record, truncated, local_port


def _read_exactly(sock, length, deadline):
    data = b""
    while len(data) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout()
        sock.settimeout(remaining)
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise DNSClientError("connection closed before a full reply arrived")
        data += chunk
    return data


def _tcp_exchange(request, packet, server, port, timeout):
    deadline = time.monotonic() + timeout
    with socket.socket(_address_family(server), socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server, port))
        local_port = sock.getsockname()[1]
        # Over TCP, every DNS message starts with its length (2 bytes).
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        length = struct.unpack("!H", _read_exactly(sock, 2, deadline))[0]
        data = _read_exactly(sock, length, deadline)
    record, truncated = check_response(request, data)
    return data, record, truncated, local_port


def exchange(request, server, port, protocol="UDP", timeout=3.0, packet=None):
    """Send one query once. Returns a dictionary describing the reply."""
    packet = packet if packet is not None else request.pack()
    function = _tcp_exchange if protocol == "TCP" else _udp_exchange
    try:
        data, record, truncated, local_port = function(request, packet, server, port, timeout)
    except socket.timeout:
        raise DNSClientError("timed out (no reply)")
    except ConnectionError:
        raise DNSClientError(f"nothing is accepting DNS requests at {server}:{port}")
    except OSError as error:
        raise DNSClientError(f"network error: {error.strerror or error}")
    return {"data": data, "record": record, "truncated": truncated,
            "local_port": local_port, "protocol": protocol}


def query(request, server, port, protocol="UDP", timeout=3.0, packet=None):
    """Like a normal DNS client: if a UDP reply is truncated, retry with TCP."""
    reply = exchange(request, server, port, protocol, timeout, packet)
    retried = False
    if reply["truncated"] and protocol == "UDP":
        reply = exchange(request, server, port, "TCP", timeout, packet)
        retried = True
    if reply["truncated"]:
        raise DNSClientError("reply was still truncated over TCP")
    reply["retried_over_tcp"] = retried
    return reply

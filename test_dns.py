"""Send a real DNS request to DNSGuard from the command line.

Examples:
    python test_dns.py example.com
    python test_dns.py example.com --type AAAA
    python test_dns.py example.com --tcp
    python test_dns.py offline-demo.dnsguard.test
"""

import argparse
import json
import sys
import time
from pathlib import Path

from dnslib import QTYPE, RCODE, DNSRecord

from dnsguard import dns_client
from dnsguard.dns_server import OFFLINE_DOMAIN
from dnsguard.domains import DomainError, normalize_domain

SERVER = "127.0.0.1"      # this tool only talks to your own computer


def configured_port():
    try:
        path = Path(__file__).resolve().parent / "config.json"
        settings = json.loads(path.read_text(encoding="utf-8-sig"))
        return int(settings["dns_port"])
    except (OSError, ValueError, KeyError, TypeError):
        return 53535


def main(argv=None):
    parser = argparse.ArgumentParser(description="Send a DNS query to DNSGuard.")
    parser.add_argument("domain", help="domain name, for example example.com")
    parser.add_argument("--type", default="A", help="record type: A, AAAA, MX, TXT ...")
    parser.add_argument("--tcp", action="store_true", help="use TCP instead of UDP")
    parser.add_argument("--port", type=int, default=configured_port())
    parser.add_argument("--timeout", type=float, default=12.0)
    args = parser.parse_args(argv)

    qtype = args.type.upper()
    try:
        domain = normalize_domain(args.domain, min_labels=1)
        request = DNSRecord.question(domain, qtype)
    except DomainError as error:
        print(f"ERROR: {error}")
        return 1
    except Exception:
        print(f"ERROR: unknown record type '{args.type}'.")
        return 1
    if not 1 <= args.port <= 65535:
        print("ERROR: the port must be from 1 to 65535.")
        return 1

    protocol = "TCP" if args.tcp else "UDP"
    print(f"Query  : {domain}  type {qtype}")
    print(f"Server : {SERVER}:{args.port}  using {protocol}")
    started = time.perf_counter()
    try:
        reply = dns_client.query(request, SERVER, args.port, protocol, args.timeout)
    except dns_client.DNSClientError as error:
        print(f"FAILED : {error}")
        print("Is DNSGuard running, and is the DNS server started?")
        return 2
    elapsed = (time.perf_counter() - started) * 1000

    answer = reply["record"]
    rcode = str(RCODE.get(answer.header.rcode))
    if reply["retried_over_tcp"]:
        print("Note   : the UDP reply was truncated, so the query was repeated over TCP")
    print(f"Reply  : {rcode}  ({len(answer.rr)} answer record(s), "
          f"{len(reply['data'])} bytes, {elapsed:.1f} ms)")
    for rr in answer.rr:
        print(f"         {rr.rname}  TTL {rr.ttl}  {QTYPE.get(rr.rtype)}  {rr.rdata}")

    if domain == OFFLINE_DOMAIN and answer.rr:
        print("Note   : OFFLINE TEST RECORD from DNSGuard, not a real internet lookup.")
    if rcode == "NXDOMAIN":
        print("Meaning: either DNSGuard BLOCKED this name, or the name does not exist.")
        print("         Query History in the dashboard shows which one it was.")
    elif rcode == "SERVFAIL":
        print("Meaning: the lookup FAILED (for example the upstream resolver did not answer).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

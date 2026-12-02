"""Tests that send REAL DNS packets to a running DNSGuard server."""

import socket
import struct
import unittest

from helpers import FAKE_IPV4, FAKE_IPV6, DNSGuardTestCase, free_port, rcode_name

from dnslib import EDNS0, QTYPE, DNSRecord

from dnsguard import dns_client
from dnsguard.dns_server import OFFLINE_DOMAIN, OFFLINE_IPV4, OFFLINE_IPV6, DNSServer


class ResolutionAndBlocking(DNSGuardTestCase):
    def test_allowed_domain_is_forwarded(self):
        answer = self.ask("example.com")
        self.assertEqual(rcode_name(answer), "NOERROR")
        self.assertEqual(str(answer.rr[0].rdata), FAKE_IPV4)
        self.assertEqual(self.upstream.seen, [("UDP", "example.com", "A")])
        self.assertEqual(self.rows()[0]["status"], "allowed")

    def test_blocked_domain_gets_nxdomain_and_is_never_forwarded(self):
        self.store.add("blacklist", "example.com", subdomains=False)
        answer = self.ask("example.com")
        self.assertEqual(rcode_name(answer), "NXDOMAIN")
        self.assertEqual(answer.rr, [])
        self.assertEqual(self.upstream.seen, [])
        row = self.rows()[0]
        self.assertEqual(row["status"], "blocked")
        self.assertIn("Blacklist: exact match", row["reason"])

    def test_whitelist_beats_blacklist(self):
        self.store.add("blacklist", "example.com", subdomains=True)
        self.store.add("whitelist", "example.com", subdomains=False)
        self.assertEqual(rcode_name(self.ask("example.com")), "NOERROR")
        self.assertIn("overrides a blacklist match", self.rows()[0]["reason"])
        # The whitelist entry is exact only, so a subdomain stays blocked.
        self.assertEqual(rcode_name(self.ask("www.example.com")), "NXDOMAIN")

    def test_subdomain_blocking_is_optional(self):
        self.store.add("blacklist", "blocked.example", subdomains=True)
        self.store.add("blacklist", "only.example", subdomains=False)
        self.assertEqual(rcode_name(self.ask("a.b.blocked.example")), "NXDOMAIN")
        self.assertEqual(rcode_name(self.ask("www.only.example")), "NOERROR")
        # "notblocked.example" merely ends with the same letters.
        self.assertEqual(rcode_name(self.ask("notblocked.example")), "NOERROR")

    def test_case_and_trailing_dot_do_not_matter(self):
        self.store.add("blacklist", "  ExAmPlE.CoM. ", subdomains=False)
        self.assertEqual(rcode_name(self.ask("EXAMPLE.com.")), "NXDOMAIN")
        self.assertEqual(self.rows()[0]["domain"], "example.com")

    def test_list_changes_apply_immediately(self):
        self.assertEqual(rcode_name(self.ask("example.com")), "NOERROR")
        self.store.add("blacklist", "example.com", False)
        self.assertEqual(rcode_name(self.ask("example.com")), "NXDOMAIN")
        self.store.add("whitelist", "example.com", False)
        self.assertEqual(rcode_name(self.ask("example.com")), "NOERROR")
        self.store.remove("whitelist", "example.com")
        self.store.remove("blacklist", "example.com")
        self.assertEqual(rcode_name(self.ask("example.com")), "NOERROR")

    def test_upstream_nxdomain_is_not_reported_as_blocked(self):
        self.assertEqual(rcode_name(self.ask("missing.example")), "NXDOMAIN")
        row = self.rows()[0]
        self.assertEqual((row["status"], row["source"]), ("allowed", "Upstream resolver"))


class RecordTypesAndProtocols(DNSGuardTestCase):
    def test_a_and_aaaa_over_udp_and_tcp(self):
        for protocol in ("UDP", "TCP"):
            for qtype, expected in (("A", FAKE_IPV4), ("AAAA", FAKE_IPV6)):
                with self.subTest(protocol=protocol, qtype=qtype):
                    answer = self.ask("example.com", qtype, protocol)
                    self.assertEqual(str(answer.rr[0].rdata), expected)
                    row = self.rows()[0]
                    self.assertEqual((row["protocol"], row["qtype"]), (protocol, qtype))

    def test_other_record_types_pass_through(self):
        for qtype in ("MX", "TXT", "CNAME"):
            with self.subTest(qtype=qtype):
                answer = self.ask("example.com", qtype)
                self.assertEqual(QTYPE.get(answer.rr[0].rtype), qtype)

    def test_unknown_record_type_passes_through_unchanged(self):
        request = DNSRecord.question("example.com", "A")
        request.q.qtype = 65280
        reply = dns_client.query(request, "127.0.0.1", self.server.port, "UDP", 5)
        self.assertIn(b"\x00\x03\x01\x02\x03", reply["data"])

    def test_blocking_covers_every_type_over_both_protocols(self):
        self.store.add("blacklist", "example.com", False)
        for protocol in ("UDP", "TCP"):
            for qtype in ("A", "AAAA", "MX", "TXT"):
                with self.subTest(protocol=protocol, qtype=qtype):
                    self.assertEqual(
                        rcode_name(self.ask("example.com", qtype, protocol)), "NXDOMAIN")
        self.assertEqual(self.upstream.seen, [])

    def test_edns_request_gets_edns_reply_when_blocked(self):
        self.store.add("blacklist", "example.com", False)
        request = DNSRecord.question("example.com")
        request.add_ar(EDNS0(udp_len=1232))
        reply = dns_client.query(request, "127.0.0.1", self.server.port, "UDP", 5)
        self.assertTrue(any(r.rtype == QTYPE.OPT for r in reply["record"].ar))

    def test_two_queries_on_one_tcp_connection(self):
        with socket.create_connection(("127.0.0.1", self.server.port), timeout=5) as sock:
            stream = sock.makefile("rb")
            for name in ("one.example", "two.example"):
                packet = DNSRecord.question(name).pack()
                sock.sendall(struct.pack("!H", len(packet)) + packet)
                length = struct.unpack("!H", stream.read(2))[0]
                self.assertEqual(len(DNSRecord.parse(stream.read(length)).rr), 1)

    def test_many_simultaneous_queries(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=10) as pool:
            answers = list(pool.map(lambda n: self.ask(f"host{n}.example"), range(40)))
        self.assertTrue(all(len(a.rr) == 1 for a in answers))
        self.assertEqual(len(self.rows()), 40)


class Truncation(DNSGuardTestCase):
    def test_truncated_upstream_reply_is_fetched_again_over_tcp(self):
        self.upstream.mode = "truncate"
        answer = self.ask("example.com")
        self.assertEqual(str(answer.rr[0].rdata), FAKE_IPV4)
        self.assertEqual([seen[0] for seen in self.upstream.seen], ["UDP", "TCP"])

    def test_large_reply_tells_udp_client_to_use_tcp(self):
        self.upstream.mode = "truncate"
        request = DNSRecord.question("big.example", "TXT")
        first = dns_client.exchange(request, "127.0.0.1", self.server.port, "UDP", 5)
        self.assertTrue(first["truncated"])
        self.assertLessEqual(len(first["data"]), 512)
        full = dns_client.query(request, "127.0.0.1", self.server.port, "UDP", 5)
        self.assertTrue(full["retried_over_tcp"])
        self.assertEqual(len(full["record"].rr), 15)

    def test_edns_client_can_receive_large_udp_reply(self):
        request = DNSRecord.question("big.example", "TXT")
        request.add_ar(EDNS0(udp_len=4096))
        reply = dns_client.exchange(request, "127.0.0.1", self.server.port, "UDP", 5)
        self.assertFalse(reply["truncated"])
        self.assertGreater(len(reply["data"]), 512)

    def test_still_truncated_over_tcp_is_a_failure(self):
        self.upstream.mode = "truncate_always"
        self.assertEqual(rcode_name(self.ask("example.com")), "SERVFAIL")
        self.assertEqual(self.rows()[0]["status"], "failed")


class UpstreamFailures(DNSGuardTestCase):
    def check_failure(self, mode, expected_reason):
        self.upstream.mode = mode
        for protocol in ("UDP", "TCP"):
            with self.subTest(mode=mode, protocol=protocol):
                answer = self.ask("example.com", protocol=protocol)
                self.assertEqual(rcode_name(answer), "SERVFAIL")
                row = self.rows()[0]
                self.assertEqual(row["status"], "failed")   # NOT "blocked"
                if protocol == "UDP":
                    self.assertIn(expected_reason, row["reason"])

    def test_timeout(self):
        self.check_failure("silent", "timed out")

    def test_garbage_reply(self):
        self.check_failure("garbage", "invalid response")

    def test_wrong_transaction_id(self):
        self.check_failure("wrong_id", "transaction ID")

    def test_answer_for_a_different_question(self):
        self.check_failure("wrong_question", "different question")

    def test_upstream_servfail_and_refused(self):
        self.check_failure("servfail", "SERVFAIL")
        self.check_failure("refused", "REFUSED")

    def test_fake_packet_is_ignored_and_real_reply_accepted(self):
        self.upstream.mode = "spoof_then_ok"
        self.assertEqual(str(self.ask("example.com").rr[0].rdata), FAKE_IPV4)

    def test_upstream_not_running(self):
        self.upstream.close()
        self.assertEqual(rcode_name(self.ask("example.com")), "SERVFAIL")
        self.assertEqual(self.rows()[0]["status"], "failed")

    def test_blocking_still_works_when_upstream_is_down(self):
        self.upstream.close()
        self.store.add("blacklist", "example.com", False)
        self.assertEqual(rcode_name(self.ask("example.com")), "NXDOMAIN")


class OfflineRecord(DNSGuardTestCase):
    def test_offline_record_needs_no_upstream(self):
        self.upstream.close()
        for protocol in ("UDP", "TCP"):
            self.assertEqual(str(self.ask(OFFLINE_DOMAIN, "A", protocol).rr[0].rdata),
                             OFFLINE_IPV4)
        self.assertEqual(str(self.ask(OFFLINE_DOMAIN, "AAAA").rr[0].rdata), OFFLINE_IPV6)
        self.assertIn("OFFLINE TEST", str(self.ask(OFFLINE_DOMAIN, "TXT").rr[0].rdata))
        no_data = self.ask(OFFLINE_DOMAIN, "MX")
        self.assertEqual((rcode_name(no_data), no_data.rr), ("NOERROR", []))
        self.assertEqual(self.rows()[0]["source"], "Local OFFLINE TEST record")

    def test_offline_record_can_be_blocked_and_whitelisted(self):
        self.store.add("blacklist", OFFLINE_DOMAIN, False)
        self.assertEqual(rcode_name(self.ask(OFFLINE_DOMAIN)), "NXDOMAIN")
        self.store.add("whitelist", OFFLINE_DOMAIN, False)
        self.assertEqual(rcode_name(self.ask(OFFLINE_DOMAIN)), "NOERROR")
        self.assertEqual(self.upstream.seen, [])


class MalformedRequests(DNSGuardTestCase):
    def test_bad_packets_do_not_crash_the_server(self):
        header = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        packets = {
            "cut-off question": header + b"\x07exam",
            "pointer loop": header + b"\xc0\x0c\x00\x01\x00\x01",
            "random bytes": b"\x12\x34\x01\x00" + b"\xff" * 60,
            "huge record count": b"\x12\x34\x01\x00\xff\xff\xff\xff\xff\xff\xff\xff",
        }
        for label, packet in packets.items():
            with self.subTest(label):
                reply = self.send_raw(packet)
                self.assertEqual(reply[:2], b"\x12\x34")
                self.assertEqual(reply[3] & 0x0F, 1)        # 1 = FORMERR
        self.assertIsNone(self.send_raw(b"abc", timeout=0.3))   # too short to answer
        self.assertEqual(rcode_name(self.ask("example.com")), "NOERROR")
        malformed = [r for r in self.rows() if r["reason"] == "Malformed DNS packet"]
        self.assertEqual(len(malformed), len(packets) + 1)

    def test_empty_datagram(self):
        self.assertIsNone(self.send_raw(b"", timeout=0.3))
        self.assertEqual(rcode_name(self.ask("example.com")), "NOERROR")

    def test_response_packets_are_ignored(self):
        reply = DNSRecord.question("example.com").reply().pack()
        self.assertIsNone(self.send_raw(reply, timeout=0.3))
        self.assertEqual(self.rows(), [])

    def test_unsupported_queries(self):
        two = DNSRecord.question("example.com")
        two.add_question(DNSRecord.question("example.org").q)
        self.assertEqual(self.send_raw(two.pack())[3] & 0x0F, 1)     # FORMERR
        status = DNSRecord.question("example.com")
        status.header.opcode = 2
        self.assertEqual(self.send_raw(status.pack())[3] & 0x0F, 4)  # NOTIMP
        transfer = DNSRecord.question("example.com", "AXFR")
        self.assertEqual(self.send_raw(transfer.pack())[3] & 0x0F, 5)  # REFUSED
        self.assertEqual(self.upstream.seen, [])

    def test_broken_tcp_clients(self):
        for data in (b"\x00", b"\x00\x50short", b"\x00\x00", b"\x00\x05hello"):
            with socket.create_connection(("127.0.0.1", self.server.port), timeout=2) as sock:
                sock.sendall(data)
        self.assertEqual(rcode_name(self.ask("example.com", protocol="TCP")), "NOERROR")

    def test_dot_inside_one_label_cannot_fake_a_domain(self):
        self.store.add("whitelist", "good.example", False)
        packet = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                  b"\x0cgood.example\x00\x00\x01\x00\x01")
        self.send_raw(packet)
        self.assertEqual(self.wait_for_rows(1)[0]["domain"], "good\\046example")


class QueryLogging(DNSGuardTestCase):
    def test_every_field_is_recorded(self):
        self.ask("example.com", "AAAA", "TCP")
        row = self.rows()[0]
        self.assertEqual(
            (row["client_ip"], row["domain"], row["qtype"], row["status"], row["protocol"]),
            ("127.0.0.1", "example.com", "AAAA", "allowed", "TCP"))
        self.assertRegex(row["timestamp"], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}$")
        self.assertGreater(row["response_ms"], 0)
        self.assertGreater(row["client_port"], 0)

    def test_statistics_come_from_real_rows(self):
        self.assertEqual(self.log.stats()["total"], 0)
        self.store.add("blacklist", "bad.example", True)
        self.ask("bad.example")
        self.ask("bad.example")
        self.ask("x.bad.example")
        self.ask("good.example")
        self.upstream.mode = "servfail"
        self.ask("broken.example")
        stats = self.log.stats()
        self.assertEqual(
            [stats[k] for k in ("total", "allowed", "blocked", "failed", "block_percent")],
            [5, 1, 3, 1, 60.0])
        self.assertEqual(stats["top_blocked"][0], {"domain": "bad.example", "count": 2})

    def test_search_filter_and_clear(self):
        self.ask("alpha.example")
        self.ask("beta.example")
        self.assertEqual(self.log.history(search="ALPHA")[0], 1)
        self.assertEqual(self.log.history(status="blocked")[0], 0)
        self.assertEqual(self.log.history(search="' OR 1=1 --")[0], 0)
        self.log.clear()
        self.assertEqual(self.log.history()[0], 0)

    def test_dns_keeps_working_if_logging_fails(self):
        def broken(entry):
            raise OSError("disk full (pretend)")
        self.log.add = broken
        self.assertEqual(rcode_name(self.ask("example.com")), "NOERROR")


class StartAndStop(DNSGuardTestCase):
    def test_stop_releases_the_port_and_restart_works(self):
        port = self.server.port
        self.server.settings["dns_port"] = port
        self.ask("example.com", protocol="TCP")
        self.ask("example.com", protocol="UDP")
        for _ in range(3):
            self.server.stop()
            self.assertFalse(self.server.running)
            for protocol in ("UDP", "TCP"):
                with self.assertRaises(dns_client.DNSClientError):
                    dns_client.query(DNSRecord.question("example.com"),
                                     "127.0.0.1", port, protocol, 0.5)
            self.server.start()
            self.assertEqual(rcode_name(self.ask("example.com")), "NOERROR")
            self.assertEqual(rcode_name(self.ask("example.com", protocol="TCP")), "NOERROR")

    def test_start_and_stop_twice_is_harmless(self):
        port = self.server.port
        self.server.start()
        self.assertEqual(self.server.port, port)
        self.server.stop()
        self.server.stop()

    def test_port_conflict_gives_a_clear_message(self):
        second = DNSServer(self.store, self.log,
                           {**self.settings, "dns_port": self.server.port})
        with self.assertRaises(RuntimeError) as caught:
            second.start()
        self.assertIn(str(self.server.port), str(caught.exception))
        self.assertFalse(second.running)
        self.assertEqual(rcode_name(self.ask("example.com")), "NOERROR")

    def test_conflict_when_only_tcp_port_is_taken(self):
        port = free_port()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as other:
            other.bind(("127.0.0.1", port))
            other.listen()
            second = DNSServer(self.store, self.log, {**self.settings, "dns_port": port})
            with self.assertRaises(RuntimeError):
                second.start()
        # The UDP half must have been released again.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", port))

    def test_refuses_public_addresses(self):
        for address in ("0.0.0.0", "192.168.1.10"):
            server = DNSServer(self.store, self.log,
                               {**self.settings, "listen_address": address})
            with self.assertRaises(RuntimeError):
                server.start()

    def test_listens_on_loopback_only(self):
        for server in self.server._servers:
            self.assertEqual(server.server_address[0], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()

"""Tests for the two filtering policies: Default Allow and Default Deny.

The policy is decided by the one existing engine (DomainStore.check). The DNS server
asks it for every request, and the proxy asks the DNS server, so the proxy has no policy
code of its own (one test checks that).
"""

import json
import tempfile
import unittest
from pathlib import Path

from helpers import ROOT, DNSGuardTestCase, rcode_name
from test_browser_dashboard import BrowserPanelCase
from test_browser_proxy import ProxyCase

from dnsguard import config
from dnsguard.config import POLICY_ALLOW, POLICY_DENY
from dnsguard.domains import (ALLOWED_BUILTIN, ALLOWED_DEFAULT, ALLOWED_WHITELIST,
                              BLOCKED_BLACKLIST, BLOCKED_DENY, DomainStore)
from dnsguard.dns_server import OFFLINE_DOMAIN, OFFLINE_IPV4, new_check_name

LABELS = (BLOCKED_BLACKLIST, BLOCKED_DENY, ALLOWED_WHITELIST, ALLOWED_DEFAULT)


class Engine(unittest.TestCase):
    """The decision itself, without any network."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.store = DomainStore(Path(folder.name) / "lists.json")

    def test_the_four_history_labels_are_the_requested_words(self):
        self.assertEqual(LABELS, ("Blocked by blacklist", "Blocked by Default Deny policy",
                                  "Allowed by whitelist", "Allowed by default"))

    def test_default_allow_is_the_initial_policy_and_the_default_argument(self):
        self.assertEqual(config.validate({})["policy"], POLICY_ALLOW)
        self.assertEqual(config.DEFAULTS["policy"], "default_allow")
        result = self.store.check("example.com")
        self.assertEqual((result["blocked"], result["decision"], result["reason"]),
                         (False, ALLOWED_DEFAULT, "Not on any list"))

    def test_default_allow_behaves_as_before(self):
        self.store.add("blacklist", "bad.com", True)
        self.store.add("whitelist", "good.bad.com", False)
        for domain, blocked, decision in (
                ("random.org", False, ALLOWED_DEFAULT),
                ("bad.com", True, BLOCKED_BLACKLIST),
                ("www.bad.com", True, BLOCKED_BLACKLIST),
                ("good.bad.com", False, ALLOWED_WHITELIST),            # whitelist wins
                ("x.good.bad.com", True, BLOCKED_BLACKLIST)):          # exact entry only
            with self.subTest(domain=domain):
                result = self.store.check(domain, POLICY_ALLOW)
                self.assertEqual((result["blocked"], result["decision"]), (blocked, decision))

    def test_default_deny_blocks_everything_that_is_not_whitelisted(self):
        for domain in ("example.com", "www.example.com", "a.b.c.example.org", "com"):
            with self.subTest(domain=domain):
                result = self.store.check(domain, POLICY_DENY)
                self.assertTrue(result["blocked"])
                self.assertEqual(result["decision"], BLOCKED_DENY)
                self.assertIn("Default Deny", result["reason"])
                self.assertIn("not on the Whitelist", result["explanation"])

    def test_default_deny_allows_the_whitelist_exact_entry_only(self):
        self.store.add("whitelist", "example.com", False)
        allowed = self.store.check("example.com", POLICY_DENY)
        self.assertEqual((allowed["blocked"], allowed["decision"]), (False, ALLOWED_WHITELIST))
        sub = self.store.check("www.example.com", POLICY_DENY)
        self.assertEqual((sub["blocked"], sub["decision"]), (True, BLOCKED_DENY))
        self.assertIn("covers only the exact name", sub["explanation"])
        self.assertTrue(self.store.check("notexample.com", POLICY_DENY)["blocked"])

    def test_default_deny_allows_subdomains_when_the_entry_says_so(self):
        self.store.add("whitelist", "example.com", True)
        for domain in ("example.com", "www.example.com", "a.b.example.com", "WWW.Example.COM."):
            with self.subTest(domain=domain):
                result = self.store.check(domain, POLICY_DENY)
                self.assertEqual((result["blocked"], result["decision"]),
                                 (False, ALLOWED_WHITELIST))
        for domain in ("notexample.com", "example.com.evil.org", "com", "example.org"):
            with self.subTest(domain=domain):
                self.assertTrue(self.store.check(domain, POLICY_DENY)["blocked"])

    def test_whitelist_beats_blacklist_in_both_policies(self):
        self.store.add("blacklist", "example.com", True)
        self.store.add("whitelist", "www.example.com", False)
        for policy in (POLICY_ALLOW, POLICY_DENY):
            with self.subTest(policy=policy):
                result = self.store.check("www.example.com", policy)
                self.assertEqual((result["blocked"], result["decision"]),
                                 (False, ALLOWED_WHITELIST))
                self.assertIn("overrides a blacklist match", result["reason"])

    def test_blacklist_still_blocks_under_default_deny_and_says_why(self):
        self.store.add("blacklist", "bad.com", True)
        result = self.store.check("www.bad.com", POLICY_DENY)
        self.assertEqual((result["blocked"], result["decision"]), (True, BLOCKED_BLACKLIST))
        self.assertIn("Blacklist:", result["reason"])

    def test_imported_blocklists_count_as_blacklist(self):
        self.store.import_list("Sample", "s.txt", b"ads.test\n*.track.test\n")
        self.assertEqual(self.store.check("ads.test", POLICY_DENY)["decision"], BLOCKED_BLACKLIST)
        self.assertEqual(self.store.check("a.track.test", POLICY_DENY)["decision"],
                         BLOCKED_BLACKLIST)
        self.store.add("whitelist", "ads.test", False)
        self.assertEqual(self.store.check("ads.test", POLICY_DENY)["decision"], ALLOWED_WHITELIST)

    def test_the_two_built_in_names_are_exceptions_to_default_deny(self):
        for domain in (OFFLINE_DOMAIN, new_check_name(), "x.verify.dnsguard.test"):
            with self.subTest(domain=domain):
                result = self.store.check(domain, POLICY_DENY)
                self.assertEqual((result["blocked"], result["decision"]),
                                 (False, ALLOWED_BUILTIN))
        # ...but a look-alike is not an exception, and an explicit blacklist entry still wins
        self.assertTrue(self.store.check("evil.dnsguard.test", POLICY_DENY)["blocked"])
        self.assertTrue(self.store.check("verify.dnsguard.test.evil.org", POLICY_DENY)["blocked"])
        self.store.add("blacklist", OFFLINE_DOMAIN, False)
        self.assertEqual(self.store.check(OFFLINE_DOMAIN, POLICY_DENY)["decision"],
                         BLOCKED_BLACKLIST)

    def test_unknown_policy_is_refused(self):
        with self.assertRaises(ValueError):
            self.store.check("example.com", "allow_everything")


class DNSServerPolicy(DNSGuardTestCase):
    """Real DNS packets to the real server, which asks a fake upstream."""

    def set_policy(self, policy):
        self.server.settings = {**self.server.settings, "policy": policy}

    def row(self, domain, qtype="A"):
        return next(r for r in self.wait_for_rows(1) if r["domain"] == domain
                    and r["qtype"] == qtype)

    def test_default_allow_forwards_unknown_names(self):
        record = self.ask("example.com")
        self.assertEqual(rcode_name(record), "NOERROR")
        self.assertEqual([entry[1] for entry in self.upstream.seen], ["example.com"])
        row = self.row("example.com")
        self.assertEqual((row["status"], row["decision"]), ("allowed", ALLOWED_DEFAULT))

    def test_default_deny_gives_a_genuine_nxdomain_and_never_asks_upstream(self):
        self.set_policy(POLICY_DENY)
        for protocol in ("UDP", "TCP"):
            for qtype in ("A", "AAAA", "MX", "TXT"):
                with self.subTest(protocol=protocol, qtype=qtype):
                    record = self.ask("example.com", qtype, protocol)
                    self.assertEqual(rcode_name(record), "NXDOMAIN")
                    self.assertEqual(record.rr, [])
                    self.assertEqual(record.header.rcode, 3)
        self.assertEqual(self.upstream.seen, [])                 # never forwarded
        rows = [r for r in self.rows() if r["domain"] == "example.com"]
        self.assertEqual(len(rows), 8)
        for row in rows:
            self.assertEqual((row["status"], row["rcode"], row["decision"], row["source"]),
                             ("blocked", "NXDOMAIN", BLOCKED_DENY, "DNSGuard sinkhole"))
            self.assertIn("Default Deny", row["reason"])

    def test_default_deny_allows_whitelisted_names_with_the_right_matching(self):
        self.set_policy(POLICY_DENY)
        self.store.add("whitelist", "exact.com", False)
        self.store.add("whitelist", "wide.com", True)
        expected = {"exact.com": "NOERROR", "www.exact.com": "NXDOMAIN",
                    "wide.com": "NOERROR", "a.b.wide.com": "NOERROR",
                    "notwide.com": "NXDOMAIN", "other.org": "NXDOMAIN"}
        for domain, rcode in expected.items():
            with self.subTest(domain=domain):
                self.assertEqual(rcode_name(self.ask(domain)), rcode)
        asked = sorted(entry[1] for entry in self.upstream.seen)
        self.assertEqual(asked, ["a.b.wide.com", "exact.com", "wide.com"])   # only these left

    def test_history_shows_all_four_outcomes(self):
        self.store.add("blacklist", "bad.com", True)
        self.store.add("whitelist", "good.com", False)
        self.ask("plain.com")                                    # allowed by default
        self.ask("good.com")                                     # allowed by whitelist
        self.ask("www.bad.com")                                  # blocked by blacklist
        self.set_policy(POLICY_DENY)
        self.ask("plain.com")                                    # blocked by Default Deny
        got = {(r["domain"], r["decision"]) for r in self.wait_for_rows(4)}
        self.assertEqual(got, {("plain.com", ALLOWED_DEFAULT), ("good.com", ALLOWED_WHITELIST),
                               ("www.bad.com", BLOCKED_BLACKLIST), ("plain.com", BLOCKED_DENY)})

    def test_switching_while_running_applies_to_the_very_next_request(self):
        port, starts = self.server.port, self.server.start_count
        sequence = [(POLICY_ALLOW, "NOERROR"), (POLICY_DENY, "NXDOMAIN"),
                    (POLICY_ALLOW, "NOERROR"), (POLICY_DENY, "NXDOMAIN")]
        for policy, rcode in sequence:
            with self.subTest(policy=policy):
                self.set_policy(policy)
                self.assertEqual(rcode_name(self.ask("example.com")), rcode)
        self.assertEqual((self.server.port, self.server.start_count), (port, starts))
        self.assertTrue(self.server.running)

    def test_a_policy_change_does_not_need_new_lists_or_restart(self):
        self.store.add("whitelist", "example.com", False)
        self.set_policy(POLICY_DENY)
        self.assertEqual(rcode_name(self.ask("example.com")), "NOERROR")
        self.store.remove("whitelist", "example.com")           # lists still change live
        self.assertEqual(rcode_name(self.ask("example.com")), "NXDOMAIN")

    def test_the_offline_record_works_under_both_policies(self):
        for policy in (POLICY_ALLOW, POLICY_DENY):
            with self.subTest(policy=policy):
                self.set_policy(policy)
                record = self.ask(OFFLINE_DOMAIN)
                self.assertEqual(str(record.rr[0].rdata), OFFLINE_IPV4)
        newest = self.rows()[0]
        self.assertEqual((newest["decision"], newest["source"]),
                         (ALLOWED_BUILTIN, "Local OFFLINE TEST record"))
        self.assertEqual(self.upstream.seen, [])

    def test_a_blacklisted_offline_record_is_still_blocked_by_the_blacklist(self):
        self.set_policy(POLICY_DENY)
        self.store.add("blacklist", OFFLINE_DOMAIN, False)
        self.assertEqual(rcode_name(self.ask(OFFLINE_DOMAIN)), "NXDOMAIN")
        self.assertEqual(self.rows()[0]["decision"], BLOCKED_BLACKLIST)

    def test_connection_checks_work_under_default_deny(self):
        self.set_policy(POLICY_DENY)
        name = new_check_name()
        self.assertEqual(str(self.ask(name).rr[0].rdata), "192.0.2.53")
        row = self.log.history(include_checks=True)[1][0]
        self.assertEqual((row["domain"], row["decision"]), (name, ALLOWED_BUILTIN))
        self.assertEqual(self.upstream.seen, [])

    def test_upstream_failure_under_default_allow_is_still_a_failure(self):
        self.upstream.mode = "servfail"
        self.assertEqual(rcode_name(self.ask("example.com")), "SERVFAIL")
        row = self.row("example.com")
        self.assertEqual((row["status"], row["decision"]), ("failed", ALLOWED_DEFAULT))


class DashboardPolicy(BrowserPanelCase):
    def set_policy(self, policy, **options):
        return self.post("/api/policy", {"policy": policy}, **options)

    def test_status_starts_with_default_allow(self):
        self.assertEqual(self.status()["policy"], "default_allow")

    def test_switching_policy_applies_at_once_and_is_saved_to_config_json(self):
        starts = self.server.start_count
        self.assertEqual(self.set_policy("default_deny").get_json(),
                         {"policy": "default_deny", "disconnected": 0})
        self.assertEqual(self.status()["policy"], "default_deny")
        self.assertEqual(rcode(self.ask("example.com")), "NXDOMAIN")
        saved = json.loads(self.settings_path.read_text())
        self.assertEqual(saved["policy"], "default_deny")
        self.assertEqual(saved["dns_port"], self.server.settings["dns_port"])   # nothing else changed
        self.assertEqual(config.load(self.settings_path)["policy"], "default_deny")
        self.set_policy("default_allow")
        self.assertEqual(rcode(self.ask("example.com")), "NOERROR")
        self.assertEqual(json.loads(self.settings_path.read_text())["policy"], "default_allow")
        self.assertEqual(self.server.start_count, starts)               # no restart

    def test_policy_endpoint_is_protected_and_validates(self):
        self.assertEqual(self.set_policy("default_deny", headers={}).status_code, 403)
        self.assertEqual(self.set_policy("default_deny",
                         headers={"X-DNSGuard-Token": "wrong"}).status_code, 403)
        self.assertEqual(self.set_policy("default_deny", headers={
            **self.headers, "Origin": "http://evil.example"}).status_code, 403)
        self.assertEqual(self.get("/api/policy").status_code, 405)
        for bad in ("", "deny", "DEFAULT_DENY", None, 1, ["default_deny"], "default_allow "):
            with self.subTest(bad=bad):
                self.assertEqual(self.set_policy(bad).status_code, 400)
        self.assertEqual(self.client.post("/api/policy", base_url="http://evil.example:8080",
                                          headers=self.headers,
                                          json={"policy": "default_deny"}).status_code, 403)
        self.assertEqual(self.status()["policy"], "default_allow")      # nothing changed

    def test_test_domain_shows_the_decision(self):
        def test(domain):
            return self.post("/api/test", {"domain": domain, "type": "A",
                                           "protocol": "UDP"}).get_json()

        self.set_policy("default_deny")
        blocked = test("example.com")
        self.assertEqual((blocked["status"], blocked["rcode"], blocked["decision"]),
                         ("blocked", "NXDOMAIN", BLOCKED_DENY))
        self.assertIn("Default Deny", blocked["explanation"])
        self.store.add("whitelist", "example.com", False)
        self.assertEqual(test("example.com")["decision"], ALLOWED_WHITELIST)
        offline = test(OFFLINE_DOMAIN)
        self.assertEqual((offline["status"], offline["decision"], offline["explanation"]),
                         ("allowed", ALLOWED_BUILTIN, ""))
        self.set_policy("default_allow")
        self.assertEqual(test("other.com")["decision"], ALLOWED_DEFAULT)

    def test_check_domain_follows_the_policy(self):
        self.assertFalse(self.get("/api/check?domain=example.com").get_json()["blocked"])
        self.set_policy("default_deny")
        result = self.get("/api/check?domain=example.com").get_json()
        self.assertTrue(result["blocked"])
        self.assertEqual(result["decision"], BLOCKED_DENY)

    def test_history_returns_the_decision(self):
        self.set_policy("default_deny")
        self.ask("example.com")
        rows = self.get("/api/history?search=example.com").get_json()["rows"]
        self.assertEqual(rows[0]["decision"], BLOCKED_DENY)

    def test_policy_is_not_lost_when_other_settings_are_saved(self):
        self.set_policy("default_deny")
        self.assertEqual(self.post("/api/settings", {"upstream_timeout": 2}).status_code, 200)
        self.assertEqual(json.loads(self.settings_path.read_text())["policy"], "default_deny")
        self.assertEqual(self.status()["policy"], "default_deny")
        self.assertEqual(self.post("/api/settings", {"policy": "nonsense"}).status_code, 400)

    def test_page_has_the_selector_and_the_warning(self):
        page = self.get("/").get_data(as_text=True)
        for text in ("Filtering Policy", "Default Allow", "Default Deny", 'value="default_allow"',
                     'value="default_deny"', "NXDOMAIN", "never sent to the upstream resolver",
                     "Close Protected Browser", "Launch DNSGuard Edge", "next DNS request",
                     "offline test record", "verify.dnsguard.test"):
            self.assertIn(text, page)


class ProxyUsesTheSamePolicy(ProxyCase):
    def test_default_deny_through_the_proxy(self):
        self.server.settings = {**self.server.settings, "policy": POLICY_DENY}
        self.assertEqual(self.socks("example.com")[0], 4)               # refused
        self.assertEqual(self.connections, [])
        self.assertEqual(self.upstream.seen, [])                        # not forwarded
        self.store.add("whitelist", "example.com", True)
        self.assertEqual(self.socks("www.example.com")[0], 0)           # now allowed
        self.assertEqual(self.connections, [("93.184.216.34", 443)])
        decisions = {(r["domain"], r["decision"], r["origin"]) for r in self.rows()}
        self.assertIn(("example.com", BLOCKED_DENY, "browser"), decisions)
        self.assertIn(("www.example.com", ALLOWED_WHITELIST, "browser"), decisions)

    def test_switching_policy_while_the_proxy_runs(self):
        self.assertEqual(self.socks("example.com")[0], 0)
        self.server.settings = {**self.server.settings, "policy": POLICY_DENY}
        self.assertEqual(self.socks("example.com")[0], 4)
        self.server.settings = {**self.server.settings, "policy": POLICY_ALLOW}
        self.assertEqual(self.socks("example.com")[0], 0)

    def test_the_proxy_contains_no_policy_logic_of_its_own(self):
        # It never touches the lists or the policy: it only asks the DNS server.
        import re
        source = (ROOT / "dnsguard" / "browser_proxy.py").read_text(encoding="utf-8")
        for pattern in (r"policy", r"\bstore\b", r"default_deny", r"\.check\(", r"domains"):
            self.assertIsNone(re.search(pattern, source, re.IGNORECASE), pattern)


class PolicyInConfigFile(unittest.TestCase):
    def test_policy_in_config_json(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            path = Path(folder) / "config.json"
            self.assertEqual(config.load(path)["policy"], "default_allow")      # new file
            self.assertEqual(json.loads(path.read_text())["policy"], "default_allow")
            path.write_text(json.dumps({"dns_port": 40000}))                    # an old file
            self.assertEqual(config.load(path)["policy"], "default_allow")
            path.write_text(json.dumps({"policy": "default_deny"}))
            self.assertEqual(config.load(path)["policy"], "default_deny")
            for bad in ("deny", "", None, 1, True, "Default_Deny"):
                with self.subTest(bad=bad):
                    path.write_text(json.dumps({"policy": bad}))
                    with self.assertRaises(config.ConfigError):
                        config.load(path)

    def test_the_shipped_config_starts_with_default_allow(self):
        shipped = json.loads((ROOT / "config.json").read_text(encoding="utf-8-sig"))
        self.assertEqual(shipped["policy"], "default_allow")


def rcode(record):
    return rcode_name(record)


if __name__ == "__main__":
    unittest.main()

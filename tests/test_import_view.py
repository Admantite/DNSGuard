"""Tests for viewing the domains of an imported blocklist.

Background: an imported list blocks its domains, but they are not in the user's own
Blacklist, and the API summary only carried three example names. Now every list can be
opened and its domains read, a page at a time.
"""

import io
import tempfile
import unittest
from pathlib import Path

from helpers import ROOT
from test_browser_dashboard import BASE_URL, BrowserPanelCase

from dnsguard.config import POLICY_DENY
from dnsguard.domains import BLOCKED_BLACKLIST, DomainError, DomainStore

TEN = "".join(f"site{n}.example.test\n" for n in range(1, 11)).encode()


class Engine(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "lists.json"
        self.store = DomainStore(self.path)

    def imported(self, content=TEN, name="Ten sites", **options):
        return self.store.import_list(name, "ten.txt", content, **options)["id"]

    def test_all_ten_domains_can_be_read(self):
        view = self.store.import_domains(self.imported())
        self.assertEqual((view["total"], view["name"], view["file"]), (10, "Ten sites", "ten.txt"))
        self.assertEqual([row["domain"] for row in view["rows"]],
                         sorted(f"site{n}.example.test" for n in range(1, 11)))
        for row in view["rows"]:
            self.assertEqual((row["blocked"], row["decision"]), (True, BLOCKED_BLACKLIST))

    def test_the_subdomain_flag_and_wildcard_lines(self):
        plain = self.store.import_domains(self.imported(b"a.test\n*.b.test\n"))
        self.assertEqual({r["domain"]: r["subdomains"] for r in plain["rows"]},
                         {"a.test": False, "b.test": True})        # "*." always covers subdomains
        wide = self.store.import_domains(self.imported(b"c.test\n", name="Wide", subdomains=True))
        self.assertEqual([r["subdomains"] for r in wide["rows"]], [True])

    def test_search_is_case_insensitive_and_counts_matches(self):
        view = self.store.import_domains(self.imported(), search="SITE1")
        self.assertEqual(view["total"], 2)                           # site1 and site10
        self.assertEqual([r["domain"] for r in view["rows"]],
                         ["site1.example.test", "site10.example.test"])
        self.assertEqual(self.store.import_domains(self.imported(b"x.test\n", name="X"),
                                                   search="nothing")["total"], 0)

    def test_paging_a_big_list(self):
        big = "".join(f"d{n:04d}.example.test\n" for n in range(250)).encode()
        import_id = self.imported(big, name="Big")
        first = self.store.import_domains(import_id, limit=100)
        last = self.store.import_domains(import_id, offset=200, limit=100)
        self.assertEqual((first["total"], len(first["rows"]), len(last["rows"])), (250, 100, 50))
        self.assertEqual(first["rows"][0]["domain"], "d0000.example.test")
        self.assertEqual(last["rows"][-1]["domain"], "d0249.example.test")
        self.assertEqual(self.store.import_domains(import_id, offset=5000)["rows"], [])

    def test_a_whitelist_entry_that_overrides_an_imported_domain_is_shown(self):
        import_id = self.imported()
        self.store.add("whitelist", "site3.example.test", False)
        rows = {r["domain"]: r for r in self.store.import_domains(import_id)["rows"]}
        self.assertEqual((rows["site3.example.test"]["blocked"], rows["site3.example.test"]["decision"]),
                         (False, "Allowed by whitelist"))
        self.assertTrue(rows["site4.example.test"]["blocked"])

    def test_the_policy_is_used_for_the_decision(self):
        import_id = self.imported()
        row = self.store.import_domains(import_id, policy=POLICY_DENY)["rows"][0]
        self.assertEqual(row["decision"], BLOCKED_BLACKLIST)          # the blacklist still decides

    def test_unknown_list(self):
        with self.assertRaises(DomainError):
            self.store.import_domains("nope")
        import_id = self.imported()
        self.store.remove_import(import_id)
        with self.assertRaises(DomainError):
            self.store.import_domains(import_id)

    def test_the_domains_survive_a_restart_and_the_summary_stays_small(self):
        import_id = self.imported()
        again = DomainStore(self.path)
        self.assertEqual(again.import_domains(import_id)["total"], 10)
        summary = again.snapshot()["imports"][0]
        self.assertNotIn("domains", summary)
        self.assertEqual((summary["count"], summary["name"]), (10, "Ten sites"))


class Dashboard(BrowserPanelCase):
    def upload(self, content=TEN, name="Ten sites", note="my teacher"):
        reply = self.client.post("/api/import", base_url=BASE_URL, headers=self.headers,
                                 content_type="multipart/form-data",
                                 data={"file": (io.BytesIO(content), "ten.txt"), "name": name,
                                       "source_note": note, "subdomains": "true"})
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        return reply.get_json()

    def test_every_imported_list_is_listed_with_name_source_count_and_date(self):
        self.upload()
        self.upload(b"a.test\nb.test\n", name="Two sites", note="")
        lists = {item["name"]: item for item in self.get("/api/lists").get_json()["imports"]}
        self.assertEqual(sorted(lists), ["Ten sites", "Two sites"])
        ten = lists["Ten sites"]
        self.assertEqual((ten["count"], ten["source_note"], ten["file"]), (10, "my teacher", "ten.txt"))
        self.assertRegex(ten["imported_at"], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")
        self.assertEqual(lists["Two sites"]["count"], 2)

    def test_the_domains_endpoint(self):
        import_id = self.upload()["id"]
        data = self.get(f"/api/import/{import_id}/domains").get_json()
        self.assertEqual((data["total"], len(data["rows"])), (10, 10))
        self.assertEqual(self.get(f"/api/import/{import_id}/domains?search=site10").get_json()
                         ["total"], 1)
        self.assertEqual(len(self.get(f"/api/import/{import_id}/domains?limit=3&offset=9")
                             .get_json()["rows"]), 1)
        self.assertEqual(len(self.get(f"/api/import/{import_id}/domains?limit=-5")
                             .get_json()["rows"]), 1)                  # clamped to at least 1
        self.assertEqual(self.get("/api/import/unknown/domains").status_code, 400)

    def test_the_decision_follows_the_current_policy_and_lists(self):
        import_id = self.upload()["id"]
        self.post("/api/lists/whitelist", {"domain": "site2.example.test", "subdomains": False})
        rows = {r["domain"]: r for r in self.get(f"/api/import/{import_id}/domains")
                .get_json()["rows"]}
        self.assertFalse(rows["site2.example.test"]["blocked"])
        self.assertTrue(rows["site1.example.test"]["blocked"])

    def test_imported_domains_really_block(self):
        self.upload()
        from helpers import rcode_name
        self.assertEqual(rcode_name(self.ask("site7.example.test")), "NXDOMAIN")
        self.assertEqual(rcode_name(self.ask("www.site7.example.test")), "NXDOMAIN")

    def test_page_and_script_have_the_viewer(self):
        page = self.get("/").get_data(as_text=True)
        for text in ("import-detail", "Search this list", "View domains", "not</strong> in your own"):
            self.assertIn(text, page)
        script = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
        for text in ("/domains?", "View domains", "Your own blacklist is empty"):
            self.assertIn(text, script)

    def test_reading_needs_no_token_but_importing_still_does(self):
        import_id = self.upload()["id"]
        self.assertEqual(self.client.get(f"/api/import/{import_id}/domains",
                                         base_url="http://evil.example:8080").status_code, 403)
        self.assertEqual(self.client.post("/api/import", base_url=BASE_URL, headers={},
                                          content_type="multipart/form-data",
                                          data={"file": (io.BytesIO(TEN), "x.txt")}).status_code, 403)


if __name__ == "__main__":
    unittest.main()

"""Tests for domain validation, list matching, importing and settings."""

import tempfile
import unittest
from pathlib import Path

import helpers  # noqa: F401  (adds the project folder to the import path)

from dnsguard import config
from dnsguard.domains import (MAX_FILE_BYTES, DomainError, DomainStore,
                              normalize_domain, parse_blocklist)

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class Normalising(unittest.TestCase):
    def test_good_names(self):
        self.assertEqual(normalize_domain("  WWW.Example.COM. "), "www.example.com")
        self.assertEqual(normalize_domain("_dmarc.example.com"), "_dmarc.example.com")
        self.assertEqual(normalize_domain("b\u00fccher.example"), "xn--bcher-kva.example")
        self.assertEqual(normalize_domain("localhost", min_labels=1), "localhost")

    def test_bad_input(self):
        for text in ("", "   ", ".", "com", "a..b.com", "http://example.com",
                     "example.com/path", "192.168.1.1", "::1", "-bad.example",
                     "bad-.example", "two words.com", "<script>.com", "a" * 64 + ".com",
                     ".".join(["a" * 60] * 5), "example.com..", "1.2.3", None, 5):
            with self.subTest(text=text), self.assertRaises(DomainError):
                normalize_domain(text)


class Lists(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "lists.json"
        self.store = DomainStore(self.path)

    def test_add_remove_and_reload(self):
        self.store.add("blacklist", "example.com", True)
        self.store.add("whitelist", "ok.example.com", False)
        again = DomainStore(self.path)                  # like restarting the app
        self.assertTrue(again.check("x.example.com")["blocked"])
        self.assertFalse(again.check("ok.example.com")["blocked"])
        again.remove("blacklist", "EXAMPLE.com.")
        self.assertFalse(again.check("x.example.com")["blocked"])
        with self.assertRaises(DomainError):
            again.remove("blacklist", "example.com")
        with self.assertRaises(DomainError):
            again.add("greylist", "example.com", False)

    def test_whitelist_subdomains(self):
        self.store.add("blacklist", "example.com", True)
        self.store.add("whitelist", "safe.example.com", True)
        self.assertFalse(self.store.check("a.safe.example.com")["blocked"])
        self.assertTrue(self.store.check("other.example.com")["blocked"])

    def test_reason_explains_the_decision(self):
        self.store.add("blacklist", "example.com", True)
        result = self.store.check("ads.example.com")
        self.assertEqual(result["matched"], "example.com")
        self.assertIn("subdomain match", result["reason"])
        self.assertEqual(self.store.check("example.org")["reason"], "Not on any list")

    def test_import_both_sample_formats_and_keep_source(self):
        plain = self.store.import_list(
            "Plain", "sample_blocklist.txt", (SAMPLES / "sample_blocklist.txt").read_bytes(),
            source_note="written for class")
        hosts = self.store.import_list(
            "Hosts", "C:\\somewhere\\sample_hosts.txt",
            (SAMPLES / "sample_hosts.txt").read_bytes())
        self.assertEqual((plain["count"], plain["format"]), (4, "domain list"))
        self.assertEqual((hosts["count"], hosts["format"]), (4, "hosts"))
        self.assertEqual(hosts["file"], "sample_hosts.txt")
        self.assertEqual(plain["source_note"], "written for class")
        again = DomainStore(self.path)
        self.assertIn("imported list 'Plain'", again.check("ads.classroom.test")["reason"])
        self.assertTrue(again.check("deep.badsite.test")["blocked"])      # "*." line
        self.assertFalse(again.check("x.ads.classroom.test")["blocked"])  # exact only
        self.assertFalse(again.check("localhost")["blocked"])
        again.remove_import(plain["id"])
        self.assertFalse(again.check("ads.classroom.test")["blocked"])
        self.assertTrue(again.check("popup.classroom.test")["blocked"])

    def test_import_can_cover_subdomains_and_whitelist_still_wins(self):
        self.store.import_list("L", "l.txt", b"ads.test\n", subdomains=True)
        self.assertTrue(self.store.check("a.ads.test")["blocked"])
        self.store.add("whitelist", "a.ads.test", False)
        self.assertFalse(self.store.check("a.ads.test")["blocked"])

    def test_custom_exact_entry_does_not_hide_imported_subdomain_rule(self):
        self.store.add("blacklist", "ads.test", False)
        self.store.import_list("L", "l.txt", b"*.ads.test\n")
        self.assertTrue(self.store.check("a.ads.test")["blocked"])

    def test_duplicate_name_is_rejected(self):
        self.store.import_list("Same", "a.txt", b"a.test\n")
        with self.assertRaises(DomainError):
            self.store.import_list("same", "b.txt", b"b.test\n")

    def test_unusable_files_are_rejected(self):
        for content in (b"", b"# only a comment\n", b"MZ\x00\x01binary", b"\xff\xfe\xfa",
                        b"||ads.example^\n", b"a" * (MAX_FILE_BYTES + 1)):
            with self.subTest(content=content[:20]), self.assertRaises(DomainError):
                parse_blocklist(content)

    def test_skipped_lines_are_counted(self):
        result = parse_blocklist(
            b"\xef\xbb\xbfgood.test\nnot a domain\n192.168.1.1 router.lan\n"
            b"http://bad.test/x\n0.0.0.0 0.0.0.0\n")
        self.assertEqual((result["domains"], result["skipped"]), (["good.test"], 3))

    def test_damaged_list_file_is_not_silently_replaced(self):
        self.path.write_text("{ broken", encoding="utf-8")
        with self.assertRaises(DomainError):
            DomainStore(self.path)
        self.assertEqual(self.path.read_text(encoding="utf-8"), "{ broken")

    def test_large_list_is_fast(self):
        content = "".join(f"host{n}.ads.test\n" for n in range(100_000)).encode()
        self.store.import_list("Big", "big.txt", content)
        import time
        started = time.perf_counter()
        for n in range(10_000):
            self.store.check(f"a.b.host{n}.ads.test")
        self.assertLess(time.perf_counter() - started, 1.0)


class Settings(unittest.TestCase):
    def test_defaults(self):
        clean = config.validate({})
        self.assertEqual((clean["listen_address"], clean["dns_port"]), ("127.0.0.1", 53535))

    def test_shipped_config_file_is_valid(self):
        path = Path(__file__).resolve().parent.parent / "config.json"
        self.assertEqual(config.load(path), config.validate({}))

    def test_missing_file_is_created(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            self.assertEqual(config.load(path), config.validate({}))
            self.assertTrue(path.exists())
            path.write_text("not json", encoding="utf-8")
            with self.assertRaises(config.ConfigError):
                config.load(path)

    def test_unsafe_values_are_rejected(self):
        for change in ({"listen_address": "0.0.0.0"}, {"listen_address": "192.168.1.2"},
                       {"listen_address": "localhost"}, {"dns_port": 0},
                       {"dns_port": 70000}, {"dns_port": "53"}, {"dns_port": True},
                       {"dns_port": 8080}, {"upstream_server": "dns.google"},
                       {"upstream_server": "0.0.0.0"}, {"upstream_server": "224.0.0.1"},
                       {"upstream_server": "127.0.0.1", "upstream_port": 53535},
                       {"upstream_timeout": 0}, {"upstream_timeout": 60},
                       {"auto_start": "yes"}, {"surprise": 1}):
            with self.subTest(change=change), self.assertRaises(config.ConfigError):
                config.validate(change)


if __name__ == "__main__":
    unittest.main()

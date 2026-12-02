"""Domain filtering: the blacklist, the whitelist and imported blocklists.

The decision order is always:
    1. Whitelist match        -> ALLOWED (whitelist wins over everything)
    2. Blacklist / import hit -> BLOCKED
    3. No match               -> depends on the FILTERING POLICY:
         Default Allow (the normal policy): ALLOWED
         Default Deny:                      BLOCKED (only the whitelist gets through)
       Two built-in names are exceptions to Default Deny: the offline test record
       and the *.verify.dnsguard.test connection checks.

Matching uses Python dictionaries (hash tables), so checking one domain stays
fast even with hundreds of thousands of blocked domains.
"""

import ipaddress
import json
import re
import threading
import uuid
from datetime import datetime
from pathlib import Path

from .config import POLICIES, POLICY_ALLOW, POLICY_DENY, write_json
from .dns_server import ALLOWED_BUILTIN, CHECK_SUFFIX, OFFLINE_DOMAIN

# The four outcomes that the Query History shows (plus one for built-in exceptions).
BLOCKED_BLACKLIST = "Blocked by blacklist"
BLOCKED_DENY = "Blocked by Default Deny policy"
ALLOWED_WHITELIST = "Allowed by whitelist"
ALLOWED_DEFAULT = "Allowed by default"

LIST_NAMES = ("blacklist", "whitelist")
MAX_FILE_BYTES = 5 * 1024 * 1024   # 5 MB
MAX_DOMAINS_PER_FILE = 200_000

# One "label" is the text between two dots, e.g. "www" or "example".
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")

# Hosts files use these addresses to mean "block this name".
_SINKHOLE_ADDRESSES = {"0.0.0.0", "127.0.0.1", "::", "::1"}

# Normal entries found in most hosts files. They must never be blocked.
_LOCAL_NAMES = {
    "localhost", "localhost.localdomain", "local", "broadcasthost", "0.0.0.0",
    "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
    "ip6-allnodes", "ip6-allrouters", "ip6-allhosts",
}


class DomainError(ValueError):
    """The text given by the user is not a usable domain or list."""


class RuleConflict(DomainError):
    """A one-click rule change cannot be done safely. The message explains why."""


def normalize_domain(text, min_labels=2):
    """Turn user text into the standard form used for matching.

    ' WWW.Example.COM. ' becomes 'www.example.com'.
    """
    if not isinstance(text, str):
        raise DomainError("Domain must be text.")
    domain = text.strip().lower()
    if domain.endswith("."):           # "example.com." is the same name
        domain = domain[:-1]
    if not domain:
        raise DomainError("Please enter a domain name.")
    if "://" in domain or "/" in domain:
        raise DomainError("Enter only the domain (example.com), not a web address.")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise DomainError("That is an IP address. DNSGuard filters domain names only.")
    if not domain.isascii():           # international names -> "xn--" form
        try:
            domain = domain.encode("idna").decode("ascii")
        except UnicodeError:
            raise DomainError("That international domain name is not valid.")
    labels = domain.split(".")
    if len(domain) > 253 or not all(_LABEL.match(label) for label in labels):
        raise DomainError(f"'{text.strip()[:80]}' is not a valid domain name.")
    if labels[-1].isdigit():
        raise DomainError("A domain name cannot end with a number.")
    if len(labels) < min_labels:
        raise DomainError("Enter a full domain such as example.com.")
    return domain


def parse_blocklist(content):
    """Read a plain domain list or a hosts-format file.

    Supported lines:
        ads.example.test               (plain list)
        *.tracker.example.test         (plain list: domain AND its subdomains)
        0.0.0.0 ads.example.test       (hosts format, several names allowed)
        # comment

    The file is only read as text. Nothing in it is visited or executed.
    """
    if len(content) > MAX_FILE_BYTES:
        raise DomainError("The file is larger than 5 MB.")
    if b"\x00" in content:
        raise DomainError("This is not a plain-text file.")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise DomainError("The file must be plain UTF-8 text.")

    exact, wildcard, skipped, formats = set(), set(), 0, set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("!"):
            continue
        parts = line.split()
        if len(parts) > 1:             # looks like hosts format: IP name...
            if parts[0] not in _SINKHOLE_ADDRESSES:
                skipped += 1           # a real address mapping, not a block
                continue
            names, kind = parts[1:], "hosts"
        else:
            names, kind = parts, "domain list"
        for name in names:
            if name.lower() in _LOCAL_NAMES:
                continue
            is_wildcard = kind == "domain list" and name.startswith("*.")
            try:
                domain = normalize_domain(name[2:] if is_wildcard else name)
            except DomainError:
                skipped += 1
                continue
            (wildcard if is_wildcard else exact).add(domain)
            formats.add(kind)
        if len(exact) + len(wildcard) > MAX_DOMAINS_PER_FILE:
            raise DomainError(f"The list has more than {MAX_DOMAINS_PER_FILE:,} domains.")

    if not exact and not wildcard:
        raise DomainError("No usable domains were found. Use one domain per line "
                          "or hosts format (0.0.0.0 domain).")
    return {
        "domains": sorted(exact - wildcard),
        "wildcards": sorted(wildcard),
        "skipped": skipped,
        "format": " + ".join(sorted(formats)),
    }


class DomainStore:
    """Keeps the lists in lists.json and answers 'is this domain blocked?'."""

    def __init__(self, path):
        self.path = Path(path)
        self._lock = threading.RLock()
        self._data = {"blacklist": {}, "whitelist": {}, "imports": []}
        if self.path.exists():
            try:
                saved = json.loads(self.path.read_text(encoding="utf-8"))
                if not all(isinstance(saved[key], type(value))
                           for key, value in self._data.items()):
                    raise ValueError("unexpected structure")
                self._data = saved
            except (OSError, ValueError, KeyError, TypeError) as error:
                # Do NOT silently start empty: that would switch protection off.
                raise DomainError(f"The list file {self.path} is damaged ({error}). "
                                  "Repair or rename it, then start DNSGuard again.")
        self._build_index()

    # ----- the fast lookup tables -------------------------------------------
    def _build_index(self):
        """Create lookup tables. For each list we keep:
           'exact' - names that match only themselves
           'subs'  - names that ALSO cover all of their subdomains"""
        index = {name: {"exact": {}, "subs": {}} for name in LIST_NAMES}

        def put(list_name, domain, subdomains, source):
            # setdefault keeps the first source: your own entries come first.
            index[list_name]["exact"].setdefault(domain, source)
            if subdomains:
                index[list_name]["subs"].setdefault(domain, source)

        for list_name in LIST_NAMES:
            for domain, info in self._data[list_name].items():
                put(list_name, domain, info["subdomains"], f"your custom {list_name}")
        for item in self._data["imports"]:
            source = f"imported list '{item['name']}' (file: {item['file']})"
            for domain in item["domains"]:
                put("blacklist", domain, item["subdomains"], source)
            for domain in item["wildcards"]:
                put("blacklist", domain, True, source)
        # Swapping one variable is safe while DNS threads are reading it.
        self._index = index

    @staticmethod
    def _match(tables, domain):
        """Return (matched_entry, source) or None.
        For a.b.example.com we try: itself, b.example.com, example.com, com."""
        if domain in tables["exact"]:
            return domain, tables["exact"][domain]
        labels = domain.split(".")
        for start in range(1, len(labels)):
            parent = ".".join(labels[start:])
            if parent in tables["subs"]:
                return parent, tables["subs"][parent]
        return None

    def check(self, domain, policy=POLICY_ALLOW):
        """Decide whether a domain is blocked, and explain why.

        'policy' only matters for a name that is on NO list (see the top of this file).
        'explanation' is filled only when the result may be surprising, so the user
        can immediately see why."""
        if policy not in POLICIES:
            raise ValueError(f"unknown policy {policy!r}")
        domain = domain.lower().rstrip(".")
        index = self._index
        for list_name in ("whitelist", "blacklist"):   # whitelist FIRST
            found = self._match(index[list_name], domain)
            if found:
                entry, source = found
                how = "exact match" if entry == domain else "subdomain match"
                reason = f"{list_name.title()}: {how} for '{entry}' in {source}"
                blocked = list_name == "blacklist"
                explanation = ""
                if not blocked:
                    hidden = self._match(index["blacklist"], domain)
                    if hidden:
                        reason += (f" (overrides a blacklist match: '{hidden[0]}' "
                                   f"in {hidden[1]})")
                        explanation = (
                            f"NOT BLOCKED because the Whitelist wins: '{entry}' is on your "
                            f"Whitelist. The Blacklist also matches ('{hidden[0]}' in "
                            f"{hidden[1]}), but it is ignored. To block {domain}, remove "
                            f"'{entry}' from the Whitelist.")
                else:
                    parent = self._exact_only_whitelist_parent(index, domain)
                    if parent:
                        explanation = (
                            f"BLOCKED although '{parent}' is whitelisted: that Whitelist "
                            f"entry covers only the exact name, not subdomains such as "
                            f"{domain}.")
                        reason += (f" (whitelist entry '{parent}' does not include "
                                   "subdomains)")
                return {"domain": domain, "blocked": blocked, "reason": reason,
                        "matched": entry, "list": list_name, "explanation": explanation,
                        "decision": BLOCKED_BLACKLIST if blocked else ALLOWED_WHITELIST}
        if policy == POLICY_DENY:
            if domain == OFFLINE_DOMAIN or domain.endswith(CHECK_SUFFIX):
                return {"domain": domain, "blocked": False, "matched": None, "list": None,
                        "reason": "Built-in exception to Default Deny (practice record or "
                                  "connection check, not a real website)",
                        "explanation": "", "decision": ALLOWED_BUILTIN}
            explanation = (f"BLOCKED by the Default Deny policy: {domain} is not on the "
                           "Whitelist. Only whitelisted names are allowed in this policy.")
            parent = self._exact_only_whitelist_parent(index, domain)
            if parent:
                explanation += (f" The Whitelist entry '{parent}' covers only the exact "
                                "name, not subdomains.")
            return {"domain": domain, "blocked": True, "matched": None, "list": None,
                    "reason": "Default Deny policy: not on the whitelist",
                    "explanation": explanation, "decision": BLOCKED_DENY}
        return {"domain": domain, "blocked": False, "reason": "Not on any list",
                "matched": None, "list": None, "explanation": "",
                "decision": ALLOWED_DEFAULT}

    @staticmethod
    def _exact_only_whitelist_parent(index, domain):
        labels = domain.split(".")
        for start in range(1, len(labels)):
            parent = ".".join(labels[start:])
            if parent in index["whitelist"]["exact"]:
                return parent
        return None

    def conflict_notes(self, list_name, domain):
        """Plain-language warnings to show right after adding a list entry."""
        with self._lock:
            info = self._data[list_name].get(domain)
            white = dict(self._data["whitelist"])
            black = dict(self._data["blacklist"])
        if info is None:
            return []
        notes = []

        def under(entries):          # entries that are subdomains of this one
            return sorted(name for name in entries if name.endswith("." + domain))

        def shorten(names):
            return ", ".join(names[:3]) + (" and others" if len(names) > 3 else "")

        result = self.check(domain)
        if list_name == "blacklist":
            if result["list"] == "whitelist":
                notes.append(f"{domain} will NOT be blocked: the Whitelist entry "
                             f"'{result['matched']}' overrides the Blacklist. Remove "
                             f"'{result['matched']}' from the Whitelist to block it.")
            elif info["subdomains"] and under(white):
                notes.append(f"These names stay allowed because they are whitelisted: "
                             f"{shorten(under(white))}.")
        else:
            if self._match(self._index["blacklist"], domain):
                notes.append(f"{domain} is also on a Blacklist. The Whitelist wins, so it "
                             "is now ALLOWED.")
            if not info["subdomains"]:
                if domain in self._index["blacklist"]["subs"] or any(
                        domain.endswith("." + parent)
                        for parent in self._index["blacklist"]["subs"]
                        if parent in black):
                    notes.append(f"Only the exact name {domain} is allowed. Subdomains such "
                                 f"as www.{domain} are STILL BLOCKED. To allow them too, add "
                                 "it again with 'Also allow its subdomains' ticked.")
            elif under(black):
                notes.append(f"This also unblocks: {shorten(under(black))}.")
        return notes

    # ----- changing the lists -----------------------------------------------
    def _save(self):
        write_json(self.path, self._data)
        self._build_index()

    def add(self, list_name, text, subdomains):
        self._require_list(list_name)
        domain = normalize_domain(text)
        with self._lock:
            self._data[list_name][domain] = {
                "subdomains": bool(subdomains),
                "added": datetime.now().isoformat(sep=" ", timespec="seconds"),
            }
            self._save()
        return domain

    def remove(self, list_name, text):
        self._require_list(list_name)
        domain = normalize_domain(text)
        with self._lock:
            if self._data[list_name].pop(domain, None) is None:
                raise DomainError(f"'{domain}' is not in your custom {list_name}.")
            self._save()
        return domain

    def import_list(self, name, filename, content, subdomains=False, source_note=""):
        """Add a blocklist file and remember where it came from."""
        result = parse_blocklist(content)
        filename = (filename or "unnamed.txt").replace("\\", "/").split("/")[-1][:100]
        name = (name or "").strip()[:80] or filename
        with self._lock:
            if any(item["name"].lower() == name.lower() for item in self._data["imports"]):
                raise DomainError(f"A list called '{name}' is already imported.")
            record = {
                "id": uuid.uuid4().hex[:12],
                "name": name,
                "file": filename,
                "source_note": (source_note or "").strip()[:300],
                "imported_at": datetime.now().isoformat(sep=" ", timespec="seconds"),
                "subdomains": bool(subdomains),
                **result,
            }
            self._data["imports"].append(record)
            self._save()
        return self._summary(record)

    def remove_import(self, import_id):
        with self._lock:
            kept = [item for item in self._data["imports"] if item["id"] != import_id]
            if len(kept) == len(self._data["imports"]):
                raise DomainError("That imported list no longer exists.")
            self._data["imports"] = kept
            self._save()

    # ----- one-click rule changes (used by the Live Domain Monitor) -----------------
    # They only use add() and remove() and the normal check(), so the rules stay in one
    # place. They never remove a rule that belongs to a different (broader) name.
    @staticmethod
    def _inherited(tables, domain):
        """A broader entry (a parent that covers its subdomains) that matches `domain`,
        not counting an entry for `domain` itself. Returns (entry, source) or None."""
        labels = domain.split(".")
        for start in range(1, len(labels)):
            parent = ".".join(labels[start:])
            if parent in tables["subs"]:
                return parent, tables["subs"][parent]
        return None

    @staticmethod
    def _outcome(message, removed, added, result, notes=()):
        return {"message": message, "removed": removed, "added": added,
                "decision": result, "notes": list(notes)}

    def block(self, text, policy=POLICY_ALLOW):
        """Make `text` blocked. Removes the name's OWN whitelist entry and adds a blacklist
        entry (with subdomains). A broader whitelist entry cannot be removed safely, so
        that is explained instead."""
        domain = normalize_domain(text)
        with self._lock:
            broader = self._inherited(self._index["whitelist"], domain)
            if broader:
                raise RuleConflict(
                    f"Cannot block {domain}: the whitelist entry '{broader[0]}' ({broader[1]}) "
                    f"covers it, and the whitelist always wins. That entry also covers other "
                    f"names, so DNSGuard will not remove it for you. Change it on the Domain "
                    f"Lists page if you really want to block {domain}.")
            removed, added = [], []
            own = self._data["whitelist"].get(domain)
            if own is not None:
                self.remove("whitelist", domain)
                removed.append(f"whitelist entry for {domain}")
            result = self.check(domain, policy)
            if result["list"] == "blacklist":
                message = f"{domain} is already blocked: {result['reason']}."
            else:
                self.add("blacklist", domain, True)
                added.append(f"blacklist entry for {domain} (with subdomains)")
                message = f"{domain} is now blocked."
            notes = []
            if own is not None and own["subdomains"]:
                notes.append(f"The removed whitelist entry also covered the subdomains of "
                             f"{domain}; they now follow the blacklist entry or the policy.")
            notes += self.conflict_notes("blacklist", domain) if added else []
            return self._outcome(message, removed, added, self.check(domain, policy), notes)

    def allow(self, text, policy=POLICY_ALLOW):
        """Make `text` allowed. Removes the name's OWN blacklist entry. If something broader
        (a parent blacklist entry, an imported list, or Default Deny) still blocks it, a
        whitelist entry for exactly this name is added: the whitelist wins, and the broad
        rule stays in place for every other name."""
        domain = normalize_domain(text)
        with self._lock:
            removed, added, notes = [], [], []
            own = self._data["blacklist"].get(domain)
            if own is not None:
                self.remove("blacklist", domain)
                removed.append(f"blacklist entry for {domain}")
                if own["subdomains"]:
                    notes.append(f"The removed blacklist entry also covered the subdomains of "
                                 f"{domain}; they are not blocked by it any more.")
            result = self.check(domain, policy)
            if result["blocked"]:
                self.add("whitelist", domain, False)
                added.append(f"whitelist entry for {domain} (exact name only)")
                why = ("the policy is Default Deny" if result["list"] is None
                       else result["reason"])
                notes.append(f"{domain} was still blocked because {why}. That rule stays for "
                             f"all other names; the whitelist entry for {domain} overrides it.")
                notes += self.conflict_notes("whitelist", domain)
                message = f"{domain} is now allowed."
            else:
                message = (f"{domain} was already allowed: {result['reason']}."
                           if not removed else f"{domain} is now allowed.")
            return self._outcome(message, removed, added, self.check(domain, policy), notes)

    def reset(self, text, policy=POLICY_ALLOW):
        """Remove the name's OWN entries from both lists, so that only broader rules and
        the policy decide. Imported lists and parent entries are never touched."""
        domain = normalize_domain(text)
        with self._lock:
            removed = []
            for list_name in LIST_NAMES:
                if domain in self._data[list_name]:
                    self.remove(list_name, domain)
                    removed.append(f"{list_name} entry for {domain}")
            result = self.check(domain, policy)
            if removed:
                message = f"Removed your {' and '.join(removed)}."
            else:
                message = f"{domain} has no rule of its own, so nothing was removed."
            message += f" Now: {result['decision']} ({result['reason']})."
            return self._outcome(message, removed, [], result)

    # ----- reading the lists ------------------------------------------------
    @staticmethod
    def _summary(item):
        """Information about an imported list, without its (large) contents."""
        info = {key: value for key, value in item.items()
                if key not in ("domains", "wildcards")}
        info["count"] = len(item["domains"]) + len(item["wildcards"])
        info["wildcard_count"] = len(item["wildcards"])
        info["sample"] = (item["wildcards"] + item["domains"])[:3]
        return info

    def import_domains(self, import_id, search="", offset=0, limit=100, policy=POLICY_ALLOW):
        """The domains of ONE imported list, a page at a time (a list can have 200,000).
        Each row says whether the entry covers subdomains and what the rules decide about
        that name today (a whitelist entry can override an imported entry)."""
        with self._lock:
            item = next((i for i in self._data["imports"] if i["id"] == import_id), None)
            if item is None:
                raise DomainError("That imported list no longer exists.")
            entries = [(d, item["subdomains"]) for d in item["domains"]]
            entries += [(d, True) for d in item["wildcards"]]
        search = (search or "").strip().lower()
        entries = sorted(entry for entry in entries if search in entry[0])
        page = entries[max(offset, 0):max(offset, 0) + limit]
        rows = []
        for domain, subdomains in page:
            result = self.check(domain, policy)
            rows.append({"domain": domain, "subdomains": subdomains,
                         "blocked": result["blocked"], "decision": result["decision"]})
        return {"id": import_id, "name": item["name"], "file": item["file"],
                "total": len(entries), "rows": rows}

    def snapshot(self):
        with self._lock:
            result = {
                name: [{"domain": domain, **info,
                        "note": self._row_note(name, domain, info["subdomains"])}
                       for domain, info in sorted(self._data[name].items())]
                for name in LIST_NAMES
            }
            result["imports"] = [self._summary(item) for item in self._data["imports"]]
        return result

    def _row_note(self, list_name, domain, subdomains):
        """A short warning shown next to an entry that overlaps the other list."""
        if list_name == "blacklist":
            result = self.check(domain)
            if result["list"] == "whitelist":
                return f"NOT blocking: Whitelist entry '{result['matched']}' overrides it."
            allowed = [name for name in self._data["whitelist"] if name.endswith("." + domain)]
            if subdomains and allowed:
                return f"Except whitelisted: {', '.join(sorted(allowed)[:3])}"
            return ""
        notes = []
        hidden = self._match(self._index["blacklist"], domain)
        if hidden:
            notes.append(f"Overrides the Blacklist ('{hidden[0]}').")
        if not subdomains and domain in self._index["blacklist"]["subs"]:
            notes.append("Its subdomains are still blocked.")
        return " ".join(notes)

    @staticmethod
    def _require_list(list_name):
        if list_name not in LIST_NAMES:
            raise DomainError("List must be 'blacklist' or 'whitelist'.")

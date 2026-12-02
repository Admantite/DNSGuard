# DNSGuard

**DNS Sinkhole with Policy-Based Access Control and Real-Time Connection Monitoring.**

[Showcase website](https://Admantite.github.io/DNSGuard/) ·
[Download v1.0.0](https://github.com/Admantite/DNSGuard/releases/download/v1.0.0/DNSGuard-1.0.0.zip) ·
[User guide](USER_GUIDE.md) · [Demonstration guide](DEMONSTRATION_GUIDE.md)

![The DNSGuard dashboard](docs/assets/dashboard.png)

DNSGuard is a **real DNS server** that runs on your own Windows computer. It receives DNS
requests, checks every name against your whitelist and blacklist and a selectable filtering
policy, **blocks** unwanted names with a genuine `NXDOMAIN`, **forwards** permitted names to a
real DNS resolver, and **records** every request. A small local **SOCKS5 proxy** lets one
dedicated Microsoft Edge window use it, so real browser traffic is filtered **without changing
any Windows setting and without administrator rights**. It is a Network Security course
project for learning, not commercial security software.

> Only the DNSGuard Edge window is protected, not the whole computer. See [Limitations](#limitations).

## Features

* **Real DNS sinkhole** - UDP and TCP server, real packet decoding, `NXDOMAIN` for blocked
  names, validated upstream replies, `SERVFAIL` for failures (never disguised as a block).
* **Policy-based access control** - **Default Allow** (blacklist mode) or **Default Deny**
  (allowlist-only mode), switchable at run time and saved in `config.json`. The whitelist
  always beats the blacklist; exact-name and subdomain matching.
* **Blocklist import** - plain domain lists and hosts files; every imported list can be opened
  and its domains read.
* **Dedicated Edge window** - launched, verified and closed from the dashboard, with its own
  profile folder; your normal Edge profile is never touched.
* **Real-time connection monitoring** - the **Live Domain Monitor** shows DNS history next to
  the connections that are open right now, with one-click **Block**, **Allow**, **Reset rule**
  and **Disconnect**.
* **Live enforcement** - when a rule or the policy changes, open proxy connections that are no
  longer allowed are closed immediately on both sides.
* **Query history** - every request with its origin (browser, dashboard test, other) and its
  decision (blocked by blacklist, blocked by Default Deny, allowed by whitelist, allowed by default).
* **Safe by design** - everything listens on `127.0.0.1` only; Host-header, Origin and CSRF-token
  checks on the dashboard; no registry, firewall, DNS or proxy changes; no HTTPS interception.
* **271 automated tests**, including real sockets, a fake upstream resolver and race conditions.

## Screenshots

All screenshots show only fictional demonstration data (`*.example.test`) and `example.*`
names, on random local ports.

| | |
|---|---|
| ![Browser Protection panel](docs/assets/browser-protection.png)<br>**Browser Protection:** DNS server, proxy, protected browser and *verified* connection are four separate facts. | ![Default Deny policy](docs/assets/default-deny.png)<br>**Filtering Policy:** Default Deny blocks everything that is not whitelisted. |
| ![Live Domain Monitor](docs/assets/live-monitor.png)<br>**Live Domain Monitor:** DNS history next to open connections, with one-click rule actions. | ![Domain lists and imports](docs/assets/domain-lists.png)<br>**Domain Lists:** blacklist, whitelist and imported blocklists. |

## Architecture

```
 DNSGuard Edge window (own profile)             ordinary Edge and other apps: not involved
        |  SOCKS5 CONNECT  "example.com:443"
        v
 Browser proxy    127.0.0.1:1080   ports 80/443 only, host names only, public addresses only
        |  real DNS packets (UDP/TCP)
        v
 DNS server       127.0.0.1:53535  whitelist -> blacklist -> policy (Default Allow / Deny)
        |  blocked: NXDOMAIN  ->  the proxy refuses
        |  allowed: ask the upstream resolver (1.1.1.1:53) -> the proxy connects to that number
        v
 SQLite query history  <--  Dashboard (Flask)  127.0.0.1:8080
```

| Service | Default address | Purpose |
|---|---|---|
| Dashboard (Flask) | `127.0.0.1:8080` | The web page you control everything from |
| DNS server | `127.0.0.1:53535` (UDP + TCP) | The filtering engine; never uses port 53 |
| Browser proxy (SOCKS5) | `127.0.0.1:1080` | Lets only the DNSGuard Edge window use the DNS server |
| Upstream resolver | `1.1.1.1:53` | Answers permitted names (changeable in Settings) |

The ports can be changed in **Settings** or `config.json`. Nothing listens beyond the local computer.

### Browser protection in one picture

```
 DNSGuard Edge window (own profile folder)        your ordinary Edge: not involved
        |  SOCKS5: "connect me to example.com:443"
        v
 Browser proxy  127.0.0.1:1080  -- rules: ports 80/443, host names only, public addresses only
        |  real DNS packets (UDP), through dns_client.py
        v
 DNS server  127.0.0.1:53535 --- blacklisted: NXDOMAIN -> the proxy refuses (nothing is reached)
        |                         allowed: ask upstream (1.1.1.1) -> the proxy connects to that number
        v
 Query History (origin "Browser")
```

* **Protected:** the connections of the DNSGuard Edge window only. **Not protected:**
  your ordinary Edge, other browsers, and every other program on the laptop.
* The dashboard shows four separate facts: DNS server running, browser proxy running,
  protected browser open, and **browser DNS connection verified**. "Verified" appears
  only after a lookup of that window really arrived at DNSGuard through the proxy.
* DNSGuard changes **no** Windows setting (DNS, proxy, adapters, registry, firewall,
  Defender), starts no service or scheduled task, never touches your normal Edge
  profile, never turns off certificate checks or browser security, and never reads or
  alters HTTPS contents.
* The old system-wide "Protection Mode" (port 53, changing the Windows DNS setting) was
  **retired**. An old `config.json` is migrated automatically; if Windows is still set
  to a local DNS server the dashboard warns you (it only looks; see `RESTORE_MY_DNS.txt`).

## Installation (Windows)

**You need:** Windows 10 or 11, **Python 3.10 or newer** ([python.org](https://www.python.org/downloads/),
tick *Add python.exe to PATH*), **Microsoft Edge** (included with Windows 11) and internet access for the
one-time setup. No administrator rights are needed.

1. Download **`DNSGuard-1.0.0.zip`** from the [latest release](https://github.com/Admantite/DNSGuard/releases/latest)
   (or `git clone https://github.com/Admantite/DNSGuard.git`) and extract it anywhere.
2. Double-click **`Setup.bat`** (creates a private `.venv` and installs `dnslib` and `Flask`).
3. Double-click **`Start DNSGuard.bat`**. The dashboard opens at **http://127.0.0.1:8080**. Keep the black window open.

Or, by hand, in PowerShell inside the project folder:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Run the tests (they need no internet and never open a real browser):

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

## Usage

1. Open the dashboard and check that **DNS server** and **Browser proxy** say *Running*.
2. Press **Launch DNSGuard Edge**. A separate Edge window opens; *Browser DNS connection* turns to **Verified**
   only after a lookup from that window really reached DNSGuard.
3. Browse in that window. **Query History** shows every request with its origin and decision.
4. Add a domain to the **Blacklist** (or press **Block** in the **Live Domain Monitor**): open connections to it
   are closed at once and new ones are refused. **Allow** or removing the rule lets it through again - no restart.
5. Try **Default Deny** in *Filtering Policy*: only whitelisted names work.
6. Press **Close Protected Browser** when finished. Stop DNSGuard with **Ctrl+C**.

The [Demonstration guide](DEMONSTRATION_GUIDE.md) has a complete step-by-step script.

## Technology

| Part | Technology |
|---|---|
| Language | Python 3.10+ (tested with 3.13) |
| DNS packets | [dnslib](https://pypi.org/project/dnslib/) (decoding and building); sockets and `socketserver` from the standard library |
| Dashboard | [Flask](https://pypi.org/project/Flask/) with plain HTML, CSS and JavaScript (no framework, no outside scripts) |
| Storage | SQLite (history), JSON files (lists and settings) |
| Browser | Microsoft Edge with per-process command-line options |
| Tests | `unittest`, real sockets, a fake upstream resolver |

## Documentation

| Guide | What is inside |
|---|---|
| [USER_GUIDE.md](USER_GUIDE.md) | Install, use, and fix problems |
| [DEMONSTRATION_GUIDE.md](DEMONSTRATION_GUIDE.md) | A step-by-step demo |
| [RESTORE_MY_DNS.txt](RESTORE_MY_DNS.txt) | Only for the retired system-wide mode: how to put Windows DNS back to Automatic |

## Filtering policies (Default Allow and Default Deny)

The dashboard has a **Filtering Policy** selector. It decides what happens to a name that
is on **no list**. The lists themselves work the same in both policies, and the
**whitelist always beats the blacklist**.

| | **Default Allow** (blacklist mode, the initial policy) | **Default Deny** (allowlist-only mode) |
|---|---|---|
| On the whitelist | allowed | allowed |
| On the blacklist (and not whitelisted) | blocked | blocked |
| On no list | **allowed** (forwarded to the upstream resolver) | **blocked**: genuine NXDOMAIN, **never forwarded** upstream |
| Whitelist entry options | exact name, or with subdomains | exact name, or with subdomains (an exact entry does **not** allow `www.`) |

* The policy is saved in `config.json` (`"policy": "default_allow"` or `"default_deny"`),
  so it is still active after a restart. New installations start with Default Allow.
* A change applies to the **next DNS request**; the DNS server is not restarted.
* The decision is made by the one existing engine (`DomainStore.check`). The DNS server
  uses it for every request, and the browser proxy only asks the DNS server, so there is
  **no policy code in the proxy**.
* **Open connections are checked too:** when you change the policy, DNSGuard closes the
  open proxy connections that are no longer allowed (see "Live enforcement"). Content the
  browser already downloaded can stay visible until it is reloaded.
* **Internal exceptions to Default Deny** (so the demo and the proof keep working):
  the offline test record `offline-demo.dnsguard.test`, and the connection checks
  `*.verify.dnsguard.test` (the "Verified" proof and the start page of DNSGuard Edge).
  They are answered by DNSGuard itself, never forwarded, and are not real websites.
  The connection checks ignore the lists in both policies. An explicit blacklist entry for
  the offline record still blocks it.
* **Query History** has a **Decision** column with exactly these outcomes:

| Decision | Status | Meaning |
|---|---|---|
| Blocked by blacklist | BLOCKED | A blacklist or imported list matched and the whitelist did not |
| Blocked by Default Deny policy | BLOCKED | Default Deny was on and the name was not whitelisted |
| Allowed by whitelist | ALLOWED | A whitelist entry matched |
| Allowed by default | ALLOWED | Default Allow was on and no list matched |
| Allowed: built-in exception | ALLOWED | The offline record or a connection check (see above) |

Under Default Deny many websites look broken, because a page also loads pieces from
other domains that are not whitelisted. That is how an allowlist works.

## Live enforcement and the Live Domain Monitor

**The problem that was found.** A rule used to be checked only when the browser asked the
proxy for a *new* connection. A browser keeps connections open and reuses them (HTTPS
keep-alive and HTTP/2). So a name that was blacklisted while a page was open could keep
working: the existing tunnel was never checked again, DNSGuard saw no new DNS request for
it, and the dashboard only showed blocked requests for other, new connections. It was not
the rule matching, the whitelist/blacklist overlap, the browser cache or a proxy bypass.
(With real Edge: after blacklisting `example.com`, a running page kept getting real,
non-cached responses for 25 seconds and DNSGuard logged **no** new lookup for it.)

**The fix.** The proxy keeps a thread-safe registry of its open connections (name, address,
port, start time). After **every** change to the lists, an import or the policy, the
dashboard calls `proxy.enforce()`: each open connection is checked again with the normal
engine and the ones that are no longer allowed are closed on both sides. Connections that
are still allowed stay open. New connections to blocked names are refused, and allowed
names work again at once, without restarting DNSGuard or the browser. There is no second
rule engine: the proxy is only given one function, `DNSServer.permits(name)`, which asks
the existing engine with the current policy.

*Race protection:* a connection is added to the registry under the same lock that
`enforce()` uses, and the rules are asked again at that moment. A rule change that happens
while a connection is being set up therefore cannot slip through: either `enforce()` sees
the connection, or the check at registration refuses it.

*What it cannot do:* content the browser has **already downloaded** (a page on screen, its
memory cache) can stay visible until it is reloaded. DNSGuard stops further network
communication with the blocked name, not the pixels already shown. The DNSGuard Edge window
also runs with a tiny disk cache (`--disk-cache-size=1`), and a test with real Edge showed
a blocked name failing even with `cache: "force-cache"`. Not tested: content already
rendered inside an open page, and service workers. You normally do not need to restart
DNSGuard Edge any more; **Close Protected Browser** + **Launch** is still the cleanest reset.

**Live Domain Monitor** (top of the *Query History* page). One row per domain:

| Column | Source |
|---|---|
| Domain, last seen, DNS requests / allowed / blocked | the saved history (**past** DNS activity) |
| Open now | the proxy's registry (connections that are open **at this moment**) |
| Addresses (where known) | the latest answer DNSGuard gave the proxy for that name, and the addresses of open connections; empty if the name was never resolved by the proxy |
| Decision now, matched rule and reason | the normal engine, asked now with the current policy |

It has a search box and filters (all, open connections now, blocked now, allowed now) and
four buttons per row. Every rule change is saved, applied and enforced on open connections
at once, and the page says what was changed and how many connections were closed:

| Button | What it does | Safety |
|---|---|---|
| **Block** | Removes the name's **own** whitelist entry and adds a blacklist entry (with subdomains). | If a **broader** whitelist entry covers the name (for example `example.com` with subdomains), DNSGuard does **not** remove it, changes nothing and explains the conflict. |
| **Allow** | Removes the name's **own** blacklist entry. If something broader still blocks it (a parent blacklist entry, an imported list, or Default Deny), it adds a whitelist entry for **exactly this name**. | The broad rule is never removed; it keeps blocking all other names. |
| **Reset rule** | Removes the name's own entries from both lists, so only broader rules and the policy decide. | Parent entries and imported lists are not touched. |
| **Disconnect** | Closes the open connections to that name. | No rule is changed. |

## What is DNS?

Computers talk to each other using numbers called **IP addresses**. People
remember **names** such as `example.com`. **DNS (Domain Name System)** is the
internet's phone book: it turns a name into an address.

1. Your program asks: "What is the address of `example.com`?"
2. A **DNS resolver** finds the answer.
3. Your program connects to that address.

Common record types:

| Type | Meaning |
|---|---|
| A | IPv4 address |
| AAAA | IPv6 address |
| CNAME | "This name is another name for that one" |
| MX | Mail server of a domain |
| TXT | Free text (often used for email security) |
| NS | Name servers of a domain |

DNS normally uses **port 53**, with **UDP** (fast, one packet each way) and
**TCP** (used when the answer is too big for UDP).

Common reply codes: **NOERROR** (success), **NXDOMAIN** (the name does not exist),
**SERVFAIL** (the server could not get an answer).

## What is a DNS sinkhole?

A **DNS sinkhole** is a DNS server that deliberately gives a "dead end" answer for
unwanted names. The program asking never learns the real address, so it cannot
connect by that name. Pi-hole is a well-known example. DNSGuard is a small
teaching version.

## How domain blocking works in DNSGuard

```
 Client (browser proxy, Test button, or test_dns.py)
        |  real DNS packet, UDP or TCP, to 127.0.0.1:53535
        v
 DNSGuard: 1. decode the packet
           2. on the WHITELIST?  yes -> permitted
           3. on a BLACKLIST?    yes -> reply NXDOMAIN, ask nobody   (BLOCKED)
           3b. on no list and the policy is Default Deny?
                                 yes -> reply NXDOMAIN, ask nobody   (BLOCKED)
                                 (except the offline record and *.verify.dnsguard.test)
           4. offline test name? yes -> answer it here               (ALLOWED)
           5. otherwise ask the upstream resolver (e.g. 1.1.1.1)
                  good answer -> pass it back                        (ALLOWED)
                  problem     -> reply SERVFAIL                      (FAILED)
           6. save the result in SQLite, then send the reply
```

Matching rules:

* **Capital letters do not matter.** `EXAMPLE.com` equals `example.com`.
* **A final dot does not matter.** `example.com.` equals `example.com`.
* **Exact entry:** blocks only that name.
* **Entry with subdomains:** also blocks `www.example.com` and `a.b.example.com`.
  It does **not** block `notexample.com`, because matching works on whole labels
  (the parts between dots).
* **The whitelist always wins** over every blacklist, including imported lists. The
  dashboard explains every overlap in plain words.
* Built-in exceptions: names ending `.verify.dnsguard.test` are DNSGuard's reserved
  proof lookups (lists and policy do not apply). They are answered with a documentation
  address and hidden from the statistics. The offline test record is allowed even in
  Default Deny (see "Filtering policies").
* An upstream **NXDOMAIN** (the name really does not exist) counts as **allowed**,
  not blocked. DNSGuard did not block it.
* An upstream problem gives **SERVFAIL** and counts as **failed**. DNSGuard never
  pretends that a failure is a block.

Domains are kept in Python dictionaries (hash tables). To check
`a.b.example.com`, DNSGuard looks up only four strings (the name and each parent),
however long the blocklist is.

## Why this matters for Network Security

* Most programs, including a lot of malware, use DNS before they connect. This
  makes DNS a useful **control point**.
* Blocking at DNS level can stop connections to known **phishing, malware,
  tracking and command-and-control** names before they start.
* **DNS logs** help defenders investigate: which names were requested, and when.
* It shows **defence in depth**: DNS filtering is one layer. It does not replace a
  firewall, antivirus or careful users.

## How each source file works

| File | Job |
|---|---|
| `app.py` | Starting point. Allows only one copy, migrates an old config, loads settings and lists, starts the DNS server, the browser proxy and the web dashboard, handles port conflicts and Ctrl+C. |
| `dnsguard/__init__.py` | Marks the folder as a Python package and holds the version number. |
| `dnsguard/config.py` | Reads, checks and saves `config.json` (including the filtering policy), and migrates an old file. Refuses unsafe values, for example a public listening address, port 53 or forwarding to itself. |
| `dnsguard/domains.py` | Cleans domain names, stores the lists, reads imported files, and decides **blocked or allowed, and why**, including the Default Allow / Default Deny policy and the **Decision** label, and the one-click `block`, `allow` and `reset` rule changes. |
| `dnsguard/dns_server.py` | **The heart.** UDP and TCP servers, packet decoding, blocking (NXDOMAIN), the offline test record, forwarding, large-reply handling and logging. |
| `dnsguard/dns_client.py` | Sends DNS packets and checks that a reply really matches the question. Used for forwarding, the Test button and `test_dns.py`. |
| `dnsguard/database.py` | Saves each request in SQLite, records its **origin** (browser, dashboard or unknown) and calculates the dashboard numbers. |
| `dnsguard/browser_proxy.py` | **The proxy.** A small SOCKS5 server on `127.0.0.1` with a registry of its open connections that can be re-checked and closed when rules change: reads the browser's CONNECT request, applies the destination rules, resolves the name with real DNS packets to DNSGuard (A, AAAA, CNAME), refuses on NXDOMAIN or any failure, and copies bytes. |
| `dnsguard/edge_launcher.py` | Finds Edge, starts it with its own profile folder and the proxy option (fixed program, fixed arguments, no shell), and closes only that one process. |
| `dnsguard/legacy_check.py` | Read-only warning if Windows is still set to a local DNS server (reads `ipconfig /all`). Changes nothing. |
| `dnsguard/web.py` | Flask pages and API, the Test Domain function, the Browser Protection actions (launch, verify, close) and web security checks. |
| `templates/index.html` | The page with its four sections. `browser_start.html` is the first page of the DNSGuard Edge window. |
| `static/style.css` | The dark navy and teal design. |
| `static/app.js` | Buttons, forms, and a refresh every 2 seconds. Shows all outside text with `textContent`, so it cannot run as code. `browser_start.js` runs the check on the start page. |
| `test_dns.py` | Command-line tool that sends a real query to DNSGuard by UDP or TCP. |
| `tests/` | 271 automated tests. `helpers.py` is a **fake upstream resolver**. One test scans the project to prove it has no code that changes system settings. |
| `RESTORE_MY_DNS.txt` | Only for people who used the old Protection Mode: plain-text steps to put Windows DNS back to Automatic. Needs no DNSGuard. |
| `config.json` | Settings (policy, ports, upstream resolver). |
| `samples/` | Two harmless practice blocklists with invented `.test` names. |
| `Setup.bat` | Creates `.venv` and installs the libraries. |
| `Start DNSGuard.bat` | Starts the application. |
| `Create Desktop Shortcut.bat` | Optional Desktop shortcut. |

Imported blocklists are listed on the *Domain Lists* page (name, source, domain count, import
date). **View domains** opens every domain of a list, a page at a time, with a search box.
They are separate from your own Blacklist, which holds only entries you typed.

Created while running, in the `data/` folder: `lists.json` (your lists),
`queries.db` (history), `dnsguard.lock` (prevents two copies) and `edge-profile/` (the
private profile folder of the DNSGuard Edge window).

**Suggested reading order for study:** `domains.py` (`check`), then
`dns_server.py` (`handle_query` and `_forward`), then `dns_client.py`
(`check_response`), then `browser_proxy.py` (`open_connection`, `DNSGuardResolver`), then
`web.py` (`run_test_query` and `protect`).

## Safety design

* The DNS server, the proxy and the dashboard listen only on **loopback**
  (`127.0.0.1`). Other computers cannot connect.
* **Nothing in DNSGuard changes Windows**: no script, no administrator rights, no
  `ExecutionPolicy Bypass`, no registry, firewall, Defender, DNS or proxy settings, no
  scheduled tasks or services. A test checks the project's files for this. The only
  programs it starts are `msedge.exe` (the DNSGuard window) and the read-only
  `ipconfig /all` (the warning about the old setting).
* **The Edge launcher is fixed:** a program found in the normal install folders, a fixed
  list of arguments, no shell, no input from the dashboard, a profile folder that
  belongs to DNSGuard (the normal Edge profile is refused), no weakened browser
  security, and **Close** touches only the process DNSGuard started.
* **The proxy is strict:** SOCKS5 CONNECT only, ports 80 and 443, host names only, public
  addresses only, at most 100 connections, time-outs, and **no fallback** to Windows DNS
  or any other resolver. It connects to the numeric address DNSGuard returned.
* **Live enforcement:** open proxy connections are re-checked after every rule or policy
  change and closed if no longer allowed. No new rule engine: the proxy only calls
  `DNSServer.permits()`.
* **No TLS interception:** HTTPS is passed through unread.
* **Protection is verified, not assumed:** "Verified" needs a real lookup of the
  protected window to arrive at DNSGuard through the proxy.
* Web protection: **Host header check** (against DNS rebinding), **secret token**
  and **Origin check** (against cross-site request forgery), and security headers
  (against framing and outside scripts). Launching, verifying and closing the browser
  are protected state-changing actions with no input.
* Replies from upstream are accepted only if the **transaction ID** and the
  **question** match. A new random ID is used for each forwarded request.
* Bad packets get an error reply or are ignored. The server keeps running.
* Uploads are limited to 5 MB of plain text and 200,000 domains. Names are only
  read, never visited.
* SQL uses `?` placeholders, which prevents SQL injection.
* Flask debug mode and automatic reload are never used.
* DNS history stays on your computer. The only data DNSGuard sends out is the
  **permitted DNS queries** that go to your chosen upstream resolver (by default
  `1.1.1.1`, Cloudflare), and the connections that the DNSGuard Edge window makes.
## Running the automated tests

Open PowerShell in the project folder:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The tests use temporary folders, a fake resolver and a fake website on your own
computer. They do not touch your lists or history, never open a real browser and need no
internet. They cover allowed and blocked lookups, whitelist priority, subdomains, A and
AAAA records, UDP and TCP, malformed packets, upstream failures, truncation, logging,
start and stop, importing, settings, the dashboard and its security checks, and the real
`app.py` program. For the browser protection they also cover: real DNS packets sent by
the proxy, allowed connections, blacklisted names, whitelist priority, CNAME aliases,
every kind of DNS failure, proxy start, stop and port conflicts, broken SOCKS5
requests, refusal of direct IPs, private addresses and other ports, the connection
limit, the safe Edge arguments, isolation from the normal Edge profile, the closing of
only the DNSGuard process, the three separate status facts, the protected endpoints, and
the migration of an old `config.json` and history file. For the filtering policies they
cover both policies, whitelist precedence, exact and subdomain matching, the internal
exceptions, genuine NXDOMAIN without forwarding upstream, saving the policy and keeping
it after a restart of the real program, switching policy while the server and proxy run,
and the history labels. For live enforcement they cover: the registry, closing both sides
of a tunnel, keeping unrelated tunnels, exact and subdomain rules, whitelist precedence,
policy switches, refusing and re-allowing without a restart, a rule change racing a new
connection, many connections while rules flip, tunnels whose browser has gone, the
monitor data, search and filters, every one-click action (including conflicts and the
refusal to remove broad rules), persistence, and the CSRF, Origin and Host checks.

**Isolation:** "Edge" in the tests is a pretend program that only records what it was
asked to do. The proxy connects to a small local fake website, and the tests record the
numeric address it chose.

**Real Edge (by hand, throw-away data and profiles):** the launcher opened a real
DNSGuard Edge window that reached "Verified"; example.com was allowed, blocked
(including `www`), still working in an ordinary Edge, allowed again after whitelisting,
unreachable while the proxy was stopped (no direct fallback), and **Close** ended only
the DNSGuard processes.
## Limitations

**Browser protection**

1. **Only the DNSGuard Edge window is protected, not the laptop.** Your ordinary Edge,
   other browsers and every other program are unfiltered. That is deliberate: it avoids
   changing Windows.
2. **Already downloaded content can stay visible.** A page that is on screen or in the
   browser's memory cache stays until it is reloaded; DNSGuard stops further network
   communication with a blocked name and closes its open connections, but it cannot erase
   pixels already shown. The window runs with a tiny disk cache. Tested with real Edge:
   open connections are closed at once and fresh requests fail without a restart; not
   tested: content already rendered inside an open page, and service workers.
3. **Edge only, and only the tested version.** The options were checked against Edge
   158.0.4370.45. Other versions may behave differently. If Edge is missing, DNSGuard
   says so and does not use another browser or any system proxy setting.
4. **Domain level only:** it cannot block one page or path, inspect traffic or detect
   malware. Only the requested name is checked: a CNAME that leads to a blacklisted name
   is not blocked ("CNAME cloaking").
5. **The proxy has no password.** Any program on this laptop could use it (it is
   `127.0.0.1` only, public websites only, ports 80 and 443 only).
6. **Ports 80 and 443 only.** Other traffic of the window is refused by design.
7. **A resolver failure means no page:** if the upstream DNS is blocked on your network
   (common on university Wi-Fi), pages in the DNSGuard window do not open. Names that
   only your local network knows will not resolve.
8. If the black window is closed with its **X** (not Ctrl+C), the DNSGuard Edge window
   stays open but cannot reach websites; close it by hand.
9. The check that warns about the old setting reads `ipconfig /all` and looks for
   `127.0.0.1` or `::1`; it is a hint, not proof.

**Filtering in general**

10a. **Default Deny breaks most pages**, because a page needs several domains. It is
    meant for a short, known list of sites.

10. Lists are only as good as their contents. There are no automatic updates, regular
    expressions or ad-blocker syntax.
11. No DNS cache and no DNSSEC validation. Upstream queries are not encrypted. There
    is one upstream server with a single attempt per query. A reply that `dnslib`
    cannot decode is reported as SERVFAIL.
12. **Teaching scale:** not load-tested with long real-world use, no rate limiting,
    no accounts, and history grows until you clear it.
13. Any program running on your laptop can send DNS queries to DNSGuard. The
    dashboard uses Werkzeug's built-in server, meant here for localhost only.
## Reference and attribution

* **Project idea:** the DNS Sinkhole synopsis in
  [CarterPerez-dev/Cybersecurity-Projects](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/SYNOPSES/beginner/DNS.Sinkhole.md).
  That repository is published under the AGPL-3.0 licence. DNSGuard used the
  synopsis as inspiration only; it is a separate, simpler Python implementation
  and copies no code from that repository. The synopsis proposes Go and has extra
  features (automatic list updates, regex rules, caching, Docker and Raspberry Pi
  deployment) that DNSGuard does not include.
* **Standards:** RFC 1035 (DNS), RFC 6891 (EDNS0), RFC 7766 (DNS over TCP),
  RFC 6761 (reserved `.test` names), RFC 5737 and RFC 3849 (documentation
  addresses).
* **Third-party libraries** (installed by `Setup.bat`, not copied into this project):

| Library | Version tested | Licence | Used for |
|---|---|---|---|
| [dnslib](https://pypi.org/project/dnslib/) | 0.9.26 | BSD | Decoding and building DNS packets |
| [Flask](https://pypi.org/project/Flask/) | 3.1.3 | BSD-3-Clause | Web dashboard |
| Werkzeug, Jinja2, MarkupSafe, itsdangerous, click | installed with Flask | BSD family | Parts of Flask |
| blinker | installed with Flask | MIT | Part of Flask |

Python's standard library supplies the networking, SQLite and JSON.

* **AI assistance:** this project was built with the help of Claude Code (Anthropic).

## License

DNSGuard is released under the [MIT License](LICENSE). Third-party libraries keep their own licences
(see the table above). The idea for the project is credited in [Reference and attribution](#reference-and-attribution).

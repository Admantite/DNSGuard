# DNSGuard User Guide

DNSGuard is a DNS sinkhole that runs on your own computer. It has three parts:

| Part | Where it listens | Job |
|---|---|---|
| **Dashboard** | `127.0.0.1:8080` | The web page you control everything from |
| **DNS server** | `127.0.0.1:53535` | Applies your whitelist and blacklist, answers or blocks, records every request |
| **Browser proxy** (SOCKS5) | `127.0.0.1:1080` | Lets **one dedicated Edge window** use the DNS server |

**What is protected:** only the **DNSGuard Edge** window that you start from the
dashboard. Your ordinary Edge and all other programs are **not** protected and **not**
affected. DNSGuard changes **no** Windows setting (no DNS, no proxy, no adapter, no
registry, no firewall, no Defender), needs **no** administrator rights and never touches
your normal Edge profile.

## 1. Install (one time)

**You need:** Windows 11, Python 3.10 or newer (this project was tested with 3.13.1),
Microsoft Edge (installed with Windows 11), and internet for this step only.

1. Open the `DNSGuard` folder.
2. Double-click **`Setup.bat`**.
3. Wait for **"Setup finished"**, then press a key.

Setup creates a private folder called `.venv` and installs `dnslib` and `Flask`
into it. It does not change the rest of your computer.

If you move or copy the project to another computer, delete the `.venv` folder and
run `Setup.bat` again.

## 2. Start and stop

* **Start:** double-click **`Start DNSGuard.bat`**. A black window appears and the
  browser opens **http://127.0.0.1:8080**. The DNS server and the browser proxy start
  by themselves.
* **Keep the black window open.** It *is* DNSGuard.
* **Stop everything:** press **Ctrl+C** in that window (type `Y` if Windows asks).
  This also closes the DNSGuard Edge window, because that window needs the proxy.
  If you close the black window with its **X** instead, DNSGuard cannot tidy up:
  close the DNSGuard Edge window yourself.
* Starting a second time while it runs just opens the dashboard again.

**Optional Desktop shortcut:** double-click `Create Desktop Shortcut.bat`. If you
move the folder later, run it again.

| Action | What stops |
|---|---|
| **Stop DNSGuard** button | DNS server and browser proxy. The dashboard stays open. The DNSGuard Edge window stays open but cannot reach websites. |
| Ctrl+C in the black window | Everything, including the DNSGuard Edge window. |
| Closing the black window with **X** | Everything except the DNSGuard Edge window, which you must close by hand. |

If you restart DNSGuard while a dashboard tab is open, **reload the tab**. Each start
creates a new security token.

### If you used the old "Protection Mode"

Earlier versions asked you to set the Windows DNS server to `127.0.0.1` and `::1`.
That mode has been **retired**. DNSGuard no longer listens on port 53.

* On the first start, DNSGuard removes the old `mode` line from `config.json` and
  keeps a copy of the old file as `config.json.old`. It changes nothing in Windows.
* If Windows is **still** set to a local DNS server, the dashboard shows a yellow
  warning and the black window prints one. (DNSGuard found this by reading the output
  of the built-in `ipconfig /all`; it only looks.) Until you change it back, websites
  may not open in your **ordinary** programs. Follow **`RESTORE_MY_DNS.txt`**.

## 3. Dashboard

### Browser Protection panel (top)

Four separate facts, each with its own word. Read them from top to bottom:

| Line | Means | It does **not** mean |
|---|---|---|
| **1. DNS server – Running** | The DNS server is listening on `127.0.0.1:53535` | that any browser uses it |
| **2. Browser proxy – Running** | The SOCKS5 proxy is listening on `127.0.0.1:1080` | that any browser uses it |
| **3. Protected browser – Open** | DNSGuard started a DNSGuard Edge window and it is still open | that it really goes through the proxy |
| **4. Browser DNS connection – Verified** | A lookup made by that window **really arrived** at DNSGuard through the proxy | that every site is safe |

Buttons:

* **Launch DNSGuard Edge** – starts a separate Edge window with its own profile
  folder. Needs lines 1 and 2 to be *Running*.
* **Verify Connection** – opens a fresh check tab in that window. Line 4 turns to
  *Verified* only when the tab's made-up address reaches DNSGuard.
* **Close Protected Browser** – closes only the window DNSGuard started. Your ordinary
  Edge stays open.

The **start page** of the DNSGuard Edge window repeats the same check and says
**VERIFIED** or **NOT VERIFIED**. It also tells you which window you are in.

If Microsoft Edge cannot be found, line 3 says so and **Launch** stays disabled.
DNSGuard never falls back to changing Windows proxy settings.

### Filtering Policy

Choose how DNSGuard treats a name that is on **no list**:

* **Default Allow** (blacklist mode, the initial policy): allowed unless blacklisted.
* **Default Deny** (allowlist-only mode): blocked unless whitelisted. Blocked names get
  NXDOMAIN and are never sent to the upstream resolver. Exact-name and subdomain options
  of whitelist entries are respected. Two built-in exceptions stay available: the offline test
  record and DNSGuard's connection checks (`*.verify.dnsguard.test`).

In both policies the whitelist beats the blacklist. The choice is saved in `config.json`,
survives a restart and applies to the **next DNS request** without restarting anything.
It can break pages under Default Deny, because a page needs several domains.

When you change the policy, DNSGuard also checks the connections that DNSGuard Edge
already has open and closes the ones that are no longer allowed (see section 9), so you
normally do not need to restart DNSGuard Edge.

### Server bar, Test Domain and statistics

* **Server bar:** *DNSGuard is RUNNING / only PARTLY running / STOPPED*, with
  **Start DNSGuard** and **Stop DNSGuard**. If the proxy port is busy, the DNS server
  still starts and the bar shows the reason.
* **Test Domain:** type a name, choose a record type and **UDP** or **TCP**, then
  press **Test Domain**. DNSGuard sends a **real DNS packet** to its own port and
  shows:
  * the status: **ALLOWED**, **BLOCKED** or **FAILED**
  * the DNS reply code, who produced the answer, and why
  * the actual answer records

  This tests DNSGuard itself. It does **not** show that a browser is protected.
* **Add this domain to Blacklist / Whitelist:** shortcuts under the result. The
  blacklist shortcut includes subdomains; the whitelist shortcut covers only that
  exact name. Press **Test Domain** again to see the change.
* **Use the OFFLINE TEST record:** queries `offline-demo.dnsguard.test`.
* **Number cards, chart, tables:** counted from the saved history, updated every
  2 seconds. They keep their values after a restart until you clear the history.
  **Blocking percentage = blocked ÷ all requests.**

| Status | Meaning |
|---|---|
| Allowed | DNSGuard permitted it and returned an answer (this can still be NXDOMAIN if the name does not exist) |
| Blocked | A blacklist matched, so DNSGuard replied NXDOMAIN |
| Failed | No proper answer: upstream problem, bad packet or unsupported request |

**One test can create two history rows.** If an answer is too big for UDP,
DNSGuard replies "truncated" and the client asks again over TCP. Both requests
really happened, so both are recorded. Try `google.com` with type `TXT`.

### The offline test record

`offline-demo.dnsguard.test` is answered by DNSGuard itself, so it works without
internet. It is always labelled **OFFLINE TEST RECORD**.

| Type | Answer |
|---|---|
| A | `192.0.2.10` |
| AAAA | `2001:db8::10` |
| TXT | a message saying it is an offline test record |
| other | success with no records |

These addresses are reserved for examples; no real website uses them. The
blacklist and whitelist work on this name too. (The proxy would refuse to connect to
them: they are not public addresses.)

## 4. Domain Lists

* **Would this domain be blocked?** Shows the decision and the matching rule. This
  looks only at your lists and sends no DNS packet.
* **Blacklist / Whitelist:** type a domain and press **Add**. Tick "subdomains" to
  cover names under it. Adding a name again updates its subdomain setting.
  **Remove** deletes it. Changes work immediately; no restart is needed.
* Type only the name (`example.com`), not a web address (`https://example.com/page`).
* **When the two lists overlap**, a yellow box explains it, a warning appears beside
  the entry, and Test Domain and Check Domain say why. Examples:
  * *"example.com will NOT be blocked: the Whitelist entry overrides the Blacklist."*
  * *"Only the exact name is allowed. Subdomains such as www.example.com are STILL
    BLOCKED."*
* A change affects **new** DNS lookups at once. A page that the browser already has
  open or saved can still appear: see section 9, "Why a blocked site may still appear".

### Importing a blocklist

Choose a `.txt`, `.list` or `.hosts` file, optionally give it a name and note where
it came from, then press **Import List**.

Supported lines:

```text
# comments start with #
ads.example.test                      plain list
*.tracker.example.test                plain list: name and all subdomains
0.0.0.0 popup.example.test            hosts format
127.0.0.1 a.example.test b.example.test
```

* A hosts file named just `hosts` has no ending. The file picker may hide it, so
  rename a copy to `hosts.txt`.
* `localhost` lines are ignored.
* Lines that point to other IP addresses, invalid names and ad-blocker rules are
  **skipped**, and the count is shown.
* **Imported blocklists** lists every successfully imported list with its name, file, your
  source note, number of domains and import time.
* The domains of an imported list are **not** shown in your own Blacklist table (that
  table holds only entries you typed, and says so). Press **View domains** on a list to read
  all of its domains, a page at a time, with a search box. Each row shows whether the entry
  covers subdomains and what the rules decide about it now (a whitelist entry can override
  an imported domain).
* To stop blocking one name from an imported list, **whitelist** it. To remove the
  whole list, press **Remove list**.
* Try the files in the `samples` folder.

Only import text lists from sources you trust. Never open the websites in them.

## 5. Query History

Shows time, **origin**, domain, record type, UDP or TCP, status, reply code, response
time (the time DNSGuard took), who answered, and the reason. Search by domain or filter
by status. **Clear History** permanently deletes all records.

| Decision | Meaning |
|---|---|
| Blocked by blacklist | A blacklist or imported list matched |
| Blocked by Default Deny policy | Default Deny was on and the name was not whitelisted |
| Allowed by whitelist | A whitelist entry matched |
| Allowed by default | Default Allow was on and no list matched |
| Allowed: built-in exception | The offline record or a connection check |

The **Decision** column shows one of these (older rows show a dash).

| Origin | Meaning |
|---|---|
| **Browser** | The browser proxy asked DNSGuard on behalf of the DNSGuard Edge window |
| **Dashboard test** | You pressed Test Domain |
| **Other** | Anything else that sent a packet to the DNS port, for example `test_dns.py` |

The origin is written into the history after a **real** query has been logged, by
matching that one packet. Nothing is invented: if a query did not happen, there is no
row.

The history is stored in `data/queries.db` on your computer only. (A history file from
an older version is upgraded automatically; its old rows keep the origin *Other*.)

DNSGuard's own check lookups (`*.verify.dnsguard.test`) are saved but hidden, and are
not counted in the dashboard numbers. Tick the box to see them.

**Privacy:** the history lists the websites you opened in the DNSGuard Edge window.
Clear it after a demo, think before sharing screenshots, and do not share the `data`
folder. The history has no automatic size limit.

### Live Domain Monitor

At the top of the **Query History** page. One row per domain, with **DNS history** (past
requests: total, allowed, blocked, last seen) shown next to **Open now** (connections that
are open through the proxy at this moment), the addresses DNSGuard gave for the name
(only where known), the **decision now** and the **matching rule and reason**. Use the
search box and the filter (all, open connections now, blocked now, allowed now).

| Button | What it does |
|---|---|
| **Block** | Removes the name's own whitelist entry and adds a blacklist entry (with subdomains). If a broader whitelist entry covers the name, nothing is changed and the page explains the conflict. |
| **Allow** | Removes the name's own blacklist entry. If something broader still blocks it (a parent blacklist entry, an imported list or Default Deny), it adds a whitelist entry for exactly this name and keeps the broad rule for everything else. |
| **Reset rule** | Removes the name's own entries from both lists, so only broader rules and the policy decide. |
| **Disconnect** | Closes the open connections to this name. No rule changes. |

Every change is saved, applies at once and closes the open connections it affects; the
message above the table says what was changed. DNSGuard never removes a rule that belongs
to a broader name (a parent entry or an imported list) for you.

## 6. Settings

| Setting | Default | Notes |
|---|---|---|
| Filtering policy | Default Allow | Chosen on the Dashboard, not here. Saved as `policy` in `config.json`. |
| DNS server port | 53535 | Cannot be 53. |
| Browser proxy port (SOCKS5) | 1080 | Cannot be 53, the dashboard port or the DNS port. After a change, close the protected browser and launch it again. |
| Upstream DNS server | 1.1.1.1 | Must be an IP address. |
| Upstream port | 53 | Normal DNS port. |
| Upstream timeout | 3 seconds | 0.5 to 10. |
| Start automatically | on | Start DNS server and proxy when DNSGuard opens. |

Settings are saved in `config.json`. All three services stay on this computer.

## 7. Command-line tool

With DNSGuard running, open PowerShell in the project folder:

```powershell
.\.venv\Scripts\python.exe test_dns.py example.com
```

```powershell
.\.venv\Scripts\python.exe test_dns.py example.com --tcp
```

```powershell
.\.venv\Scripts\python.exe test_dns.py example.com --type AAAA
```

```powershell
.\.venv\Scripts\python.exe test_dns.py offline-demo.dnsguard.test
```

Its queries appear on the dashboard with the origin *Other*. It cannot know *why* it
got NXDOMAIN (blocked, or no such name), so check Query History for the reason.

**About `nslookup`:** do not rely on it for port 53535. On the development laptop,
Windows `nslookup` did not send anything to a custom port.

## 8. Troubleshooting

**Lookups FAIL with "timed out", but the offline record works**
Your network may block outside DNS servers (common on university Wi-Fi), or the
internet is down. To use the DNS server your network gives you:

1. Run this command (it only shows information):

   ```powershell
   ipconfig /all
   ```

2. Find **DNS Servers** under your Wi-Fi adapter.
3. Enter that IP address in **Settings → Upstream DNS server** and save.

Do not enter `127.0.0.1` with port 53535; that is DNSGuard itself. If you change
networks (hotspot ↔ university), you may need to change this setting again, or go
back to `1.1.1.1`.

**"Port 53535 is already used" or "Windows does not allow DNSGuard to use port"**
Another program has the port, or Windows has reserved it (this can change after a
restart). Choose another port in Settings, for example `53536` or `25353`, and
press Start. `test_dns.py` reads the new port from `config.json`.

**"The browser proxy could not use port 1080"**
Another program uses port 1080 (some VPN and proxy programs do). The DNS server and
dashboard still work. Choose another proxy port in Settings (for example `10800`),
close the protected browser if it is open, and press **Start DNSGuard**.

**"Port 8080 is being used by another program"**
Close that program. Advanced option, to use another dashboard port:

```powershell
.\.venv\Scripts\python.exe app.py --web-port 8090
```

**"Microsoft Edge was not found"**
DNSGuard looks only in the normal install folders (`Program Files (x86)`,
`Program Files` and `%LocalAppData%`, under `Microsoft\Edge\Application`). It does not
search elsewhere and does not use any other browser.

**"Edge closed again straight away"**
A DNSGuard Edge window from an earlier session may still be open (for example after
the black window was closed by force). Close that window by hand and press **Launch**
again.

**Line 4 stays "Not verified" or the start page says NOT VERIFIED**
The window's lookup did not reach DNSGuard. Check that lines 1 and 2 say *Running*,
close the protected browser, and launch it again. Check that no other program (a VPN,
a security tool) is interfering with `127.0.0.1:1080`.

**"DNSGuard is already running"**
Only one copy is allowed. Use the open dashboard, or close the old black window.

**"Security token missing or old"**
Reload the browser page.

**"The list file is damaged"**
`data\lists.json` cannot be read. DNSGuard stops rather than silently running with
no protection. Fix the file, or rename it to start with empty lists.

**config.json error**
Correct the value named in the message. Or rename `config.json`; DNSGuard creates a
new one with default values.

**Start over with empty lists and history:** stop DNSGuard and delete the `data`
folder. This permanently removes your lists, history and the DNSGuard Edge profile.

## 9. Browser protection: block sites in the DNSGuard Edge window

### How it works

```
DNSGuard Edge window                 DNSGuard (one program, your laptop only)
  "connect me to example.com:443"        SOCKS5 proxy  127.0.0.1:1080
        ───────────────────────────────►    |  real DNS packets (UDP)
                                            v
                                        DNS server  127.0.0.1:53535
                                            |  whitelist → blacklist → ask 1.1.1.1
                                            v
                              NXDOMAIN?  → the proxy refuses; the website is not reached
                              an address? → the proxy connects to THAT number
```

1. The dedicated Edge window sends every website connection to the local proxy and
   asks it to connect to a **name** (it does not look the name up itself).
2. The proxy resolves the name by sending real DNS packets to DNSGuard's own DNS
   server. The existing whitelist and blacklist decide.
3. A blacklisted name gets NXDOMAIN, so the proxy **refuses** and the browser cannot
   connect. Whitelisted and ordinary names resolve normally.
4. The proxy connects to the **numeric address** DNSGuard returned, without asking
   Windows or any other resolver again. HTTPS stays encrypted from the browser to the
   website; DNSGuard cannot read it and does not try to.

**The proxy never falls back** to Windows DNS or a public resolver. If DNSGuard says
NXDOMAIN or fails (SERVFAIL, bad reply, time-out, DNS server stopped), the connection
is refused.

**Rules the proxy always applies**

* Only **SOCKS5 CONNECT**, only to ports **80 and 443**.
* Only **host names**. Direct IP addresses (`8.8.8.8`, `[::1]`) are refused, and so are
  `localhost` and one-word names.
* If a name resolves to a **private or reserved** address (`192.168.x.x`, `10.x.x.x`,
  `127.x.x.x`, `169.254.x.x`, and similar), the connection is refused.
* At most 100 connections at once; idle connections are closed after 5 minutes.
* It listens on `127.0.0.1` only.

### What the DNSGuard Edge window does differently

DNSGuard starts Edge with these options (`dnsguard/edge_launcher.py`):

| Option | Why |
|---|---|
| `--user-data-dir=<DNSGuard folder>\data\edge-profile` | A profile that belongs only to DNSGuard. Your normal profile, bookmarks and passwords are never used or changed. |
| `--proxy-server=socks5://127.0.0.1:1080` | Website traffic goes to the local proxy. This is a per-window option; no Windows proxy setting is changed. |
| `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1` | The window never looks up a name itself. Only the dashboard on `127.0.0.1` is reached directly. |
| `--disk-cache-size=1` | Saved pages cannot hide a new blacklist entry (see below). |
| `--no-first-run`, `--no-default-browser-check` | Fewer start-up screens. |

It never turns off certificate checks, the sandbox or any other browser protection.
These options were checked against the installed Edge (version 158.0.4370.45 on the
development laptop): all names exist in Edge, and a test run showed that website
traffic of the window reached DNSGuard and that nothing connected directly when the
proxy was stopped.

The dashboard cannot send commands to the launcher. **Launch**, **Verify** and **Close**
take no input at all; the program, options and start page are fixed.

### Start it

1. Start DNSGuard. The panel shows lines 1 and 2 as *Running*.
2. Press **Launch DNSGuard Edge**. A separate Edge window opens on DNSGuard's start
   page, which checks the connection and says **VERIFIED**.
3. Line 3 shows *Open* and, after a moment, line 4 shows *Verified*. (If you press
   **Verify Connection** later, a new check tab is opened and line 4 changes again only
   when its lookup arrives.)
4. Open websites **in that window**. Look in **Query History**: the origin is
   *Browser*.

Your ordinary Edge window is not changed. You can tell the windows apart by the
start page and by Query History: only lookups of the DNSGuard window appear as
*Browser*.

### What happens when you change a rule

A proxy connection used to be checked only when it was opened. A browser keeps connections
open and reuses them, so a name blocked later could keep working. That was the cause of
"blocked in the history but still working". Now:

1. Every change to the lists, an import or the policy is saved first.
2. DNSGuard then re-checks **every open proxy connection** with the same rules the DNS
   server uses and **closes the ones that are no longer allowed**, on both sides. The
   message says how many were closed. Connections to names that are still allowed stay open.
3. New connections to blocked names are refused. When a name is allowed again, new
   connections work at once. Nothing is restarted.

| Still possible | Why |
|---|---|
| A page that is already on screen stays visible | The content was already downloaded. It cannot reach the blocked name any more; reloading shows an error. |
| Browser memory cache | Kept inside the running window. The window runs with `--disk-cache-size=1`, so almost nothing is saved on disk. |
| Another domain still loads | A page uses pieces from several names. Block them too (the monitor lists them). |
| Not tested | Content already rendered inside an open page, and service workers. |

If something still looks stale, press **Close Protected Browser** and **Launch DNSGuard
Edge**: that ends the whole window and all its connections.

### Close it

Press **Close Protected Browser**. DNSGuard asks only its own window to close (like
pressing **X**); if that does not work in a few seconds it ends only that one process.
It never ends other Edge processes. Stopping DNSGuard with Ctrl+C closes it too.

### Limits

* Only the DNSGuard Edge window is protected, **not** the laptop.
* Only website traffic (ports 80 and 443) that Edge sends to the proxy. Other Edge
  traffic is sent the same way, so it can also appear in the history. Traffic to other
  ports is refused.
* Edge's own **Secure DNS** (DNS over HTTPS) should not matter: the window is told
  not to look names up itself and the proxy does it (the test run showed no direct
  connections). This was not tested with Secure DNS switched on.
* Only the requested name is checked, not names inside a CNAME chain that the resolver
  hides ("CNAME cloaking"). Only domain level: it cannot block one page.
* Another program could use the proxy port on this laptop, because it has no
  password; it is limited to `127.0.0.1`, public websites and ports 80 and 443.
* Not tested: other Edge versions, a window that has been open for a long time, and
  non-Windows systems.

# Demonstration Guide

Three demonstrations:

* **Part A – Real browser blocking** (main demo, about 6–8 minutes). A dedicated Edge
  window uses DNSGuard; the ordinary Edge does not. Nothing in Windows changes.
* **Part B – Default Deny policy** (about 4 minutes, builds on Part A).
* **Part C – Dashboard-only demo** (backup; no browser involved).

Use only **your own laptop**. No Kali, virtual machine, router access or Wireshark is
needed. Use harmless names such as `example.com`.

---

## Before every demo

* Run `Setup.bat` once (already done if DNSGuard starts).
* Make sure `example.com` is on **neither** list (**Domain Lists**), then **Clear History**
  (**Query History**).
* Optional: open your **ordinary** Edge with a tab on `https://example.com` ready, so
  you can show that it is not affected.
* If Windows once used the old Protection Mode, the dashboard shows a yellow warning
  when Windows still uses a local DNS server. Follow `RESTORE_MY_DNS.txt` before the
  demo, so your internet works normally.
* Rehearse once at home. The whole flow was tested on the development laptop, but your
  laptop and Edge version can differ.

---

## Part A – Real browser blocking

### 1. Start DNSGuard and launch the protected browser

1. Double-click **`Start DNSGuard.bat`**. The dashboard opens in your normal browser.

   > "DNSGuard is one program: a DNS server on port 53535, a small proxy on port 1080
   > and this dashboard. All of them listen on my laptop only. No Windows setting is
   > changed, and I did not need administrator rights."

2. Look at **Browser Protection**: lines **1. DNS server** and **2. Browser proxy** say
   *Running*; lines 3 and 4 say *Not open* and *Not verified*.

   > "Running is not protection. Nothing uses the proxy yet."

3. Press **Launch DNSGuard Edge**. A separate Edge window opens on DNSGuard's start page.
   After a moment it says **VERIFIED**, and on the dashboard line 3 shows *Open* and line
   4 shows *Verified*.

   > "The window has its own profile folder and is told to send website connections to
   > my proxy. 'Verified' appears only because a lookup from that window really arrived
   > at DNSGuard. Starting the window alone would not have turned it green."

### 2. Open a website and show the real DNS requests

1. In the **DNSGuard Edge** window, open `https://example.com`. The "Example Domain"
   page loads.
2. On the dashboard, open **Query History** and search `example.com`.

   **Expected:** **ALLOWED / NOERROR** rows for `A` and `AAAA`, with the origin
   **Browser**.

   > "I did not press Test Domain. The browser asked my proxy, my proxy sent these real
   > DNS packets to my DNS server, and the DNS server logged them. 'Browser' is added to
   > the history after the packet was logged, by matching that exact packet."

### 3. Blacklist it while the page is still open

Keep the `example.com` page open in DNSGuard Edge. Then block it in either way:

* **Domain Lists → Blacklist:** type `example.com`, keep **Also block its subdomains**
  ticked, press **Add**; or
* **Query History → Live Domain Monitor:** find the `example.com` row (it shows **Open
  now** connections) and press **Block**.

The message says how many open connections were closed.

> "This is the same blacklist the DNS server has always used. The proxy has no list of
> its own. DNSGuard just re-checked every open connection with the same rules and closed
> the ones that are now blocked."

### 4. Show that it cannot be reached (no restart)

In the same DNSGuard Edge window press **Ctrl+Shift+R** (a reload that skips the browser's
saved copy). **Do not restart anything.** Also try `https://www.example.com`.

**Expected:** Edge shows an error page instead of the website (the words depend on the
Edge version). The monitor row now says **Blocked by blacklist** and **Open now** is 0, and
**Query History** shows new **BLOCKED / NXDOMAIN** rows, origin **Browser**. A page that was
already on screen before the reload stays visible until you reload it: DNSGuard stops the
network communication, not what was already downloaded.

> "The browser never got an address. DNSGuard said 'no such domain', so my proxy refused
> the connection. It did not ask Windows or any other resolver as a fallback."

### 5. Show that the ordinary Edge is unaffected

In your **ordinary** Edge window, open or reload `https://example.com`. It still works.

> "Only the dedicated window uses DNSGuard. DNSGuard protects the connections of that
> window, not the whole laptop. That is the honest limit of this design, and the reason
> I did not need to change Windows."

### 6. Allow it again (no restart)

Press **Allow** on the `example.com` row of the Live Domain Monitor (or remove the
blacklist entry on **Domain Lists**, or add it to the **Whitelist**). Then press
**Ctrl+Shift+R** in DNSGuard Edge: the page loads. In **Query History** the new rows are
**ALLOWED**, origin **Browser**.

> "Allow removed the name's own blacklist entry. If a broader rule had blocked it, Allow
> would have added a whitelist entry for exactly this name and left the broad rule alone."

*(Optional, whitelist priority:)* blacklist it again, also whitelist it, and read the
yellow warning aloud ("the whitelist overrides the blacklist").

### 7. Close the protected browser

Press **Close Protected Browser**. Line 3 goes back to *Not open*; line 4 to *Not
verified*. The ordinary Edge is still open and working.

> "DNSGuard closed only the window it started."

Afterwards: remove `example.com` from both lists and press **Clear History**.

### Optional: show that nothing falls back to direct

Press **Stop DNSGuard**, then try a site in the DNSGuard Edge window. It cannot connect.
(Start DNSGuard again afterwards.)

> "No proxy, no website: the window is configured not to connect directly."

### If Part A goes wrong

| Problem | What to do |
|---|---|
| **Launch DNSGuard Edge** is greyed out | Lines 1 and 2 must say *Running*. Press **Start DNSGuard**. If line 3 says Edge was not found, DNSGuard only looks in the normal install folders. |
| "The browser proxy could not use port 1080" | Another program uses it. Choose another proxy port in **Settings**, then press **Start DNSGuard**. |
| Line 4 stays *Not verified* | Close the protected browser, launch it again; check that lines 1 and 2 say *Running*. Do not claim protection until it says *Verified*. |
| "Edge closed again straight away" | A DNSGuard Edge window from an earlier session may still be open. Close it by hand and launch again. |
| The site still shows after blocking | A page already on screen stays visible: reload it (Ctrl+Shift+R). If it still loads, look at its monitor row (**Decision now**, **Open now**), check for a whitelist warning, and as a last resort press **Close Protected Browser** and **Launch DNSGuard Edge**. |
| A monitor button says it cannot change a rule | A broader rule covers the name (for example a whitelist entry with subdomains). The message names it; change it on **Domain Lists** if you want to. |
| No internet or the upstream fails | The DNS server could not reach `1.1.1.1`. Enter your network's DNS server in **Settings**, or use Part C (offline record). |

---

## Part B – Default Deny policy (about 4 minutes)

Use this after Part A, with the Filtering Policy card on the dashboard. Before you start:
`example.com` must be on **neither** list; press **Clear History**. DNSGuard Edge may be
open or closed.

### 1. Switch the policy

On the dashboard, in **Filtering Policy**, choose **Default Deny**. A message appears.

> "Until now DNSGuard allowed everything that was not blacklisted. Default Deny is the
> opposite: everything is blocked unless it is on the whitelist. I did not restart
> anything; the DNS server reads the policy for every request."

The message also says how many open connections were closed. DNSGuard re-checked every open
connection with the new policy, so you do not need to restart DNSGuard Edge. The start page
still says **VERIFIED** after a reload.

> "The connection check is a built-in exception, so my proof still works under Default
> Deny. The offline test record is the other exception."

### 2. Nothing is allowed yet

In DNSGuard Edge open `https://example.com`: it cannot be reached. In **Query History**,
search `example.com`: **BLOCKED / NXDOMAIN**, decision **Blocked by Default Deny
policy**, origin **Browser**.

> "`example.com` is on no list at all. It is blocked because it is not on the whitelist.
> DNSGuard answered NXDOMAIN itself and did **not** forward the question to 1.1.1.1."

(Optional, offline: press **Use the OFFLINE TEST record** in Test Domain. It still works,
because of the exception, while a name such as `example.org` gets NXDOMAIN.)

### 3. Whitelist one name

**Domain Lists → Whitelist:** add `example.com` with **Also allow its subdomains** **un**ticked.
Reload `https://example.com` in DNSGuard Edge (Ctrl+Shift+R): it loads.
Open `https://www.example.com`: still blocked.

> "The entry covers only the exact name, as the yellow warning says. In the history the
> decisions are **Allowed by whitelist** and **Blocked by Default Deny policy**."

Add `example.com` again with the box **ticked** (it updates the entry). After a reload,
`https://www.example.com` loads too.

### 4. The blacklist is still there

Add `example.com` to the **Blacklist** too. The whitelist wins, so the site still loads and the
history still says **Allowed by whitelist** (read the yellow overlap warning). Remove the
whitelist entry: the decision becomes **Blocked by blacklist**, not Default Deny.

### 5. Back to Default Allow

Choose **Default Allow** again, remove `example.com` from both lists, reload
`https://example.com`: **Allowed by default**.

The four outcomes:

| Decision in the history | Policy | List |
|---|---|---|
| Blocked by blacklist | either | blacklist, not whitelisted |
| Blocked by Default Deny policy | Default Deny | no list |
| Allowed by whitelist | either | whitelist |
| Allowed by default | Default Allow | no list |

A page that loads pieces from other domains looks broken under Default Deny. Show that
on purpose with a news site, then explain: *"An allowlist must name every domain a page
needs."* Switch back to Default Allow afterwards.

**If something looks wrong:** reload the page; if it still looks stale, press **Close Protected
Browser** and **Launch DNSGuard Edge**; look at the Decision column; check whether the other list
overrides.

---

## Part C – Dashboard-only demonstration (about 5 minutes)

Nothing in a browser is protected here. Say: *"This shows DNSGuard filtering requests
sent straight to its DNS port. It does not protect a browser."*

| Step | Action | Expected |
|---|---|---|
| 1 | Start DNSGuard | DNS server RUNNING on port 53535 |
| 2 | Test `example.com`, A, UDP | ALLOWED, NOERROR, real addresses |
| 3 | **Add this domain to Blacklist**, test again | BLOCKED, NXDOMAIN |
| 4 | **Add this domain to Whitelist**, test again | ALLOWED, yellow "Whitelist wins" message |
| 5 | Test `www.example.com` with **TCP** | BLOCKED: the whitelist entry covers only the exact name |
| 6 | Run `test_dns.py` (below) | `Reply  : NXDOMAIN`, and a new row in Query History (origin *Other*) |
| 7 | **Stop DNSGuard**, run it again | `FAILED : ...` (nothing answers) |

```powershell
.\.venv\Scripts\python.exe test_dns.py www.example.com
```

Afterwards, press Start and remove `example.com` from both lists.

### Offline plan (no internet)

Press **Use the OFFLINE TEST record** and repeat steps 2–4 with
`offline-demo.dnsguard.test`: first `192.0.2.10` with an orange **OFFLINE TEST
RECORD** label, then NXDOMAIN, then allowed again. (Part A needs internet to reach
`example.com`.)

> "This is DNSGuard's built-in practice record under the reserved .test ending. It
> travels as a real DNS packet, but it is **not** a real internet lookup."

```powershell
.\.venv\Scripts\python.exe test_dns.py offline-demo.dnsguard.test --tcp
```

If you use the offline plan, remember to remove this name from both lists too.

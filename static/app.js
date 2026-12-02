"use strict";
// DNSGuard dashboard script.
// SAFETY RULE: text that came from DNS packets or files is only ever shown with
// textContent, never innerHTML, so it can never run as HTML or JavaScript.

const $ = (id) => document.getElementById(id);
const TOKEN = document.querySelector('meta[name="dnsguard-token"]').content;
const PAGE_SIZE = 50;
let historyOffset = 0;
let noticeTimer = null;
let lastTestedDomain = "";

// ---------- helpers ---------------------------------------------------------
async function api(url, method = "GET", data = null) {
  const options = { method, headers: { "X-DNSGuard-Token": TOKEN } };
  if (data instanceof FormData) {
    options.body = data;
  } else if (data !== null) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(data);
  }
  let response;
  try {
    response = await fetch(url, options);
  } catch {
    throw new Error("Cannot reach DNSGuard. Is the DNSGuard window still open?");
  }
  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(result.error || `Request failed (${response.status}).`);
    error.needsConfirmation = result.needs_confirmation === true;
    throw error;
  }
  return result;
}

function notify(message, bad = false) {
  const box = $("notice");
  box.textContent = message;
  box.className = bad ? "notice bad" : "notice";
  box.hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => { box.hidden = true; }, bad ? 9000 : 4000);
}

// Create an element and put plain text in it.
function make(tag, text = "", className = "") {
  const element = document.createElement(tag);
  element.textContent = text;
  if (className) element.className = className;
  return element;
}

function cell(content, className = "") {
  const td = make("td", "", className);
  td.append(content instanceof Node ? content : String(content));
  return td;
}

const badge = (status) => make("span", status.toUpperCase(), `badge ${status}`);

function fillTable(bodyId, items, makeCells, emptyText) {
  const body = $(bodyId);
  const rows = items.map((item) => {
    const tr = document.createElement("tr");
    tr.append(...makeCells(item));
    return tr;
  });
  if (!rows.length) {
    const tr = document.createElement("tr");
    const td = cell(emptyText, "empty");
    td.colSpan = body.closest("table").querySelectorAll("th").length;
    tr.append(td);
    rows.push(tr);
  }
  body.replaceChildren(...rows);
}

// ---------- page switching ---------------------------------------------------
const PAGES = ["dashboard", "lists", "history", "settings"];

function showPage() {
  const wanted = location.hash.slice(1);
  const page = PAGES.includes(wanted) ? wanted : "dashboard";
  for (const name of PAGES) $(name).hidden = name !== page;
  for (const link of document.querySelectorAll("nav a")) {
    link.classList.toggle("active", link.hash === `#${page}`);
  }
  window.scrollTo(0, 0);
  if (page === "lists") loadLists().catch(showError);
  if (page === "history") { loadHistory().catch(showError); loadMonitor().catch(showError); }
  if (page === "settings") loadSettings().catch(showError);
}

const showError = (error) => notify(error.message, true);

// ---------- Live Domain Monitor ---------------------------------------------------
function connectionNote(result) {
  return result && result.disconnected
    ? ` Closed ${result.disconnected} open connection(s) that are no longer allowed.` : "";
}

function monitorMessage(message, good) {
  const box = $("monitor-message");
  box.textContent = message;
  box.className = good ? "guide-result good" : "guide-result";
  box.hidden = false;
}

async function monitorAction(domain, action) {
  try {
    const result = await api("/api/monitor/action", "POST", { domain, action });
    monitorMessage([result.message, ...result.notes].join(" "), true);
  } catch (error) {
    monitorMessage(error.message, false);     // for example: a conflict, explained in words
  }
  await loadMonitor();
  refreshStatus();
}

async function loadMonitor() {
  const params = new URLSearchParams({
    search: $("monitor-search").value, filter: $("monitor-filter").value });
  const data = await api(`/api/monitor?${params}`);
  $("monitor-count").textContent =
    `${data.rows.length} domain(s) · ${data.active_total} connection(s) open now`;
  fillTable("monitor-rows", data.rows, (row) => {
    const buttons = document.createElement("div");
    buttons.className = "row actions";
    for (const [label, action, style] of [["Block", "block", "danger"],
        ["Allow", "allow", "secondary"], ["Reset rule", "reset", "secondary"],
        ["Disconnect", "disconnect", "secondary"]]) {
      const button = make("button", label, `${style} small`);
      button.type = "button";
      if (action === "disconnect" && !row.active) button.disabled = true;
      button.addEventListener("click", () => monitorAction(row.domain, action));
      buttons.append(button);
    }
    const verdict = document.createElement("div");
    verdict.append(badge(row.decision.blocked ? "blocked" : "allowed"),
      make("small", row.decision.decision));
    const shown = row.addresses.slice(0, 3).join(", ");
    const more = row.addresses.length > 3 ? ` +${row.addresses.length - 3}` : "";
    return [cell(row.domain, "domain"), cell(shown ? shown + more : "–", "domain"),
      cell(row.total, "num"), cell(row.allowed, "num"), cell(row.blocked, "num"),
      cell(row.active, row.active ? "num open" : "num"),
      cell(row.last_seen ? row.last_seen.slice(11, 19) : "–"), cell(verdict),
      cell(row.decision.reason, "reason"), cell(buttons)];
  }, "No domains yet. Browse in DNSGuard Edge or use Test Domain.");
}

// ---------- Filtering policy ----------------------------------------------------
const POLICY_NAMES = { default_allow: "Default Allow", default_deny: "Default Deny" };

function showPolicy(policy) {
  for (const radio of document.querySelectorAll("input[name=policy]")) {
    radio.checked = radio.value === policy;
  }
  $("policy-hint").hidden = policy !== "default_deny";
}

async function changePolicy(event) {
  const wanted = event.target.value;
  try {
    const result = await api("/api/policy", "POST", { policy: wanted });
    notify(`${POLICY_NAMES[wanted]} is on for new DNS requests.${connectionNote(result)}`);
  } catch (error) { showError(error); }
  await refreshStatus();
}

// ---------- Browser Protection ------------------------------------------------
const ORIGIN_NAMES = { browser: "Browser", dashboard: "Dashboard test" };
const originName = (origin) => ORIGIN_NAMES[origin] || "Other";

// Show one status line: a word (Running, Open, Verified ...) and a small detail text.
function setState(id, text, on, detail = "") {
  $(id).textContent = text;
  $(id).className = on ? "state on" : "state off";
  $(`${id}-detail`).textContent = detail;
}

function showBrowserProtection(server, proxy, browser) {
  setState("st-dns", server.running ? "Running" : "Stopped", server.running,
    server.running ? `${server.address}:${server.port}` : server.error);
  setState("st-proxy", proxy.running ? "Running" : "Stopped", proxy.running,
    proxy.running ? `${proxy.address}:${proxy.port} (SOCKS5)` : proxy.error);
  setState("st-browser", browser.launched ? "Open" : "Not open", browser.launched,
    browser.found ? `Microsoft Edge ${browser.version || ""}`.trim() : "Microsoft Edge was not found");
  if (browser.verified) {
    setState("st-verified", "Verified", true, `A lookup from the protected browser reached DNSGuard at ${browser.verified_at}`);
  } else if (browser.checking) {
    setState("st-verified", "Checking…", false, "Waiting for a lookup from the protected browser");
  } else {
    setState("st-verified", "Not verified", false,
      browser.launched ? "Press Verify Connection" : "Launch DNSGuard Edge first");
  }
  const ready = server.running && proxy.running;
  $("launch-button").disabled = !browser.found || !ready;
  $("verify-button").disabled = !browser.launched || !ready;
  $("close-browser-button").disabled = !browser.launched;
}

function browserMessage(message, good) {
  const box = $("browser-message");
  box.textContent = message;
  box.className = good ? "guide-result good" : "guide-result";
  box.hidden = false;
}

async function browserAction(button, url, working, done) {
  button.disabled = true;
  browserMessage(working, false);
  try {
    await api(url, "POST");
    browserMessage(done, false);
  } catch (error) {
    browserMessage(error.message, false);
    showError(error);
  }
  await refreshStatus();
}

const launchBrowser = () => browserAction($("launch-button"), "/api/browser/launch",
  "Starting the DNSGuard Edge window…",
  "DNSGuard Edge was started. Its first page checks the connection. “Verified” appears above when a lookup from that window reaches DNSGuard.");
const verifyConnection = () => browserAction($("verify-button"), "/api/browser/verify",
  "Opening a check tab in the protected browser…",
  "A check tab was opened in DNSGuard Edge. Waiting for its lookup to reach DNSGuard…");
const closeBrowser = () => browserAction($("close-browser-button"), "/api/browser/close",
  "Closing the protected browser…", "The DNSGuard Edge window was closed. Your ordinary Edge is not affected.");

async function recheckLegacy() {
  try {
    const result = await api("/api/legacy/check", "POST");
    notify(result.detected ? "Windows still seems to use a local DNS server (127.0.0.1 or ::1)."
      : "Good: Windows no longer uses a local DNS server.", result.detected);
  } catch (error) { showError(error); }
  await refreshStatus();
}
// Plain-language warnings when the two lists overlap. They stay on screen until
// the next list change, so they cannot be missed.
function showConflicts(notes) {
  $("conflict-list").replaceChildren(...notes.map((note) => make("li", note)));
  $("conflict-box").hidden = notes.length === 0;
}

// ---------- dashboard ---------------------------------------------------------
async function refreshStatus() {
  let data;
  try {
    data = await api("/api/status");
  } catch (error) {
    $("header-status").textContent = "● Not connected";
    $("header-status").className = "pill off";
    $("server-title").textContent = "DNSGuard is not reachable";
    $("server-detail").textContent = error.message;
    return;
  }
  const { server, proxy, browser, stats, legacy, policy } = data;
  showBrowserProtection(server, proxy, browser);
  showPolicy(policy);
  $("legacy-box").hidden = !legacy.detected;
  $("legacy-note").textContent = legacy.note ? `${legacy.note} ` : "";
  const everything = server.running && proxy.running;
  $("header-status").textContent = `● DNS ${server.running ? "Running" : "Stopped"} · Proxy ${proxy.running ? "Running" : "Stopped"}`;
  $("header-status").className = everything ? "pill on" : "pill off";
  $("server-title").textContent = everything ? "DNSGuard is RUNNING"
    : (server.running || proxy.running) ? "DNSGuard is only PARTLY running" : "DNSGuard is STOPPED";
  $("server-detail").textContent = server.running
    ? `DNS server ${server.address}:${server.port} (UDP and TCP) · Upstream resolver ${server.upstream}`
    : `Press Start to listen on ${server.address}, port ${server.port}.`;
  $("server-error").textContent = server.error || proxy.error;
  $("start-button").disabled = everything;
  $("stop-button").disabled = !server.running && !proxy.running;

  for (const key of ["total", "allowed", "blocked", "failed"]) {
    $(`stat-${key}`).textContent = stats[key];
  }
  $("stat-percent").textContent = `${stats.block_percent}%`;

  const largest = Math.max(stats.allowed, stats.blocked, 1);
  $("chart").hidden = stats.total === 0;
  $("chart-empty").hidden = stats.total !== 0;
  for (const key of ["allowed", "blocked"]) {
    $(`bar-${key}`).style.width = `${(100 * stats[key]) / largest}%`;
    $(`bar-${key}-value`).textContent = stats[key];
    $(`row-${key}`).title = `${stats[key]} of ${stats.total} requests were ${key}`;
  }

  fillTable("top-blocked", stats.top_blocked,
    (item) => [cell(item.domain, "domain"), cell(item.count, "num")], "Nothing blocked yet.");

  fillTable("recent", stats.recent, (q) => [
    cell(q.timestamp.slice(11, 19)), cell(q.domain, "domain"), cell(q.qtype),
    cell(originName(q.origin)), cell(badge(q.status)), cell(q.decision || "–"), cell(q.rcode),
    cell(q.response_ms.toFixed(1), "num"),
  ], "No DNS requests yet. Try Test Domain above.");
}

async function serverAction(action) {
  $("start-button").disabled = $("stop-button").disabled = true;
  try {
    await api(`/api/server/${action}`, "POST");
    notify(action === "start" ? "DNSGuard started." : "DNSGuard stopped.");
  } catch (error) {
    showError(error);
  }
  await refreshStatus();
}

function showTestResult(result) {
  lastTestedDomain = result.domain;
  $("test-result").hidden = false;
  $("result-badge").textContent = result.status.toUpperCase();
  $("result-badge").className = `badge ${result.status}`;
  const summaries = {
    blocked: `${result.domain} was BLOCKED – DNSGuard replied ${result.rcode}.`,
    failed: `The lookup for ${result.domain} FAILED (${result.rcode}). It was not blocked.`,
    unknown: `Reply received for ${result.domain}.`,
    allowed: result.rcode === "NXDOMAIN"
      ? `${result.domain} was allowed, but the resolver says this name does not exist (NXDOMAIN).`
      : `${result.domain} was ALLOWED – reply ${result.rcode} with ${result.answers.length} answer record(s).`,
  };
  $("result-summary").textContent = summaries[result.status];
  $("result-offline").hidden = !result.offline;
  $("result-conflict").textContent = result.explanation || "";
  $("result-conflict").hidden = !result.explanation;

  const facts = [
    ["Sent to", `${result.server} using ${result.protocol}` +
      (result.retried_over_tcp ? " (UDP reply was truncated, retried over TCP)" : "")],
    ["Record type", result.type],
    ["DNS reply code", result.rcode],
    ["Decision", result.decision || "–"],
    ["Answered by", result.source],
    ["Reason", result.reason],
  ];
  if (result.response_ms !== undefined) facts.push(["Server response time", `${result.response_ms} ms`]);
  $("result-facts").replaceChildren(
    ...facts.flatMap(([name, value]) => [make("dt", name), make("dd", value)]));

  const area = $("result-answers");
  area.replaceChildren();
  if (result.answers.length) {
    const table = document.createElement("table");
    const head = document.createElement("tr");
    head.append(...["Answer name", "Type", "TTL", "Data"].map((name) => make("th", name)));
    table.append(head);
    for (const a of result.answers) {
      const tr = document.createElement("tr");
      tr.append(cell(a.name, "domain"), cell(a.type), cell(a.ttl), cell(a.data, "domain"));
      table.append(tr);
    }
    const wrap = make("div", "", "table-wrap");
    wrap.append(table);
    area.append(wrap);
  } else {
    area.append(make("p", "The DNS reply contained no answer records.", "muted"));
  }
}

async function runTest(event) {
  event.preventDefault();
  const button = $("test-button");
  button.disabled = true;
  button.textContent = "Querying…";
  $("test-result").hidden = true;
  try {
    showTestResult(await api("/api/test", "POST", {
      domain: $("test-domain").value,
      type: $("test-type").value,
      protocol: $("test-protocol").value,
    }));
  } catch (error) {
    showError(error);
  }
  button.disabled = false;
  button.textContent = "Test Domain";
  refreshStatus();
}

async function quickAdd(list) {
  try {
    const result = await api(`/api/lists/${list}`, "POST",
      { domain: lastTestedDomain, subdomains: list === "blacklist" });
    const warning = result.notes.length
      ? ` ⚠ ${result.notes.join(" ")}` : " Press Test Domain again to see the effect.";
    notify(`${result.domain} added to the ${list}.${warning}${connectionNote(result)}`,
      result.notes.length > 0);
    showConflicts(result.notes);
    $("test-result").hidden = true;
  } catch (error) {
    showError(error);
  }
}

// ---------- domain lists ------------------------------------------------------
// The domains of one imported list, a page at a time.
const DETAIL_PAGE = 100;
let detailId = "";
let detailOffset = 0;

async function loadImportDetail() {
  const params = new URLSearchParams({
    search: $("import-detail-search").value, offset: detailOffset, limit: DETAIL_PAGE });
  const data = await api(`/api/import/${encodeURIComponent(detailId)}/domains?${params}`);
  $("import-detail-title").textContent =
    `Domains in "${data.name}" (file: ${data.file}) – ${data.total} shown by this search`;
  fillTable("import-detail-rows", data.rows, (row) => [
    cell(row.domain, "domain"), cell(row.subdomains ? "Yes" : "No"),
    cell(`${row.blocked ? "Blocked" : "Allowed"}: ${row.decision}`)],
    "No domain matches.");
  const last = Math.min(detailOffset + data.rows.length, data.total);
  $("import-detail-count").textContent = data.rows.length
    ? `${detailOffset + 1}–${last} of ${data.total}` : `0 of ${data.total}`;
  $("import-detail-newer").disabled = detailOffset === 0;
  $("import-detail-older").disabled = last >= data.total;
}

function openImportDetail(id) {
  detailId = id;
  detailOffset = 0;
  $("import-detail-search").value = "";
  $("import-detail").hidden = false;
  loadImportDetail().then(() => $("import-detail").scrollIntoView({ block: "nearest" }))
    .catch(showError);
}

async function loadLists() {
  const data = await api("/api/lists");
  const imported = data.imports.reduce((sum, item) => sum + item.count, 0);
  const emptyBlacklist = data.imports.length
    ? `Your own blacklist is empty. ${imported} domain(s) from ${data.imports.length} imported list(s) are blocked as well: see Imported blocklists below.`
    : "Your blacklist is empty.";
  for (const list of ["blacklist", "whitelist"]) {
    fillTable(`${list}-rows`, data[list], (item) => {
      const button = make("button", "Remove", "danger small");
      button.type = "button";
      button.addEventListener("click", async () => {
        try {
          const result = await api(`/api/lists/${list}`, "DELETE", { domain: item.domain });
          notify(`${item.domain} removed from the ${list}.${connectionNote(result)}`);
          showConflicts([]);
          $("check-result").hidden = true;
          await loadLists();
        } catch (error) { showError(error); }
      });
      const domain = make("div", item.domain);
      if (item.note) domain.append(make("span", `⚠ ${item.note}`, "row-note"));
      return [cell(domain, "domain"), cell(item.subdomains ? "Yes" : "No"), cell(button)];
    }, list === "blacklist" ? emptyBlacklist : `Your ${list} is empty.`);
  }

  fillTable("import-rows", data.imports, (item) => {
    const name = document.createElement("div");
    name.append(make("strong", item.name),
      make("small", `File: ${item.file}`),
      make("small", item.source_note ? `Source: ${item.source_note}` : "Source: not given"),
      make("small", `Examples: ${item.sample.join(", ")}`));
    const button = make("button", "Remove list", "danger small");
    button.type = "button";
    button.addEventListener("click", async () => {
      if (!confirm(`Remove the imported list "${item.name}"?`)) return;
      try {
        await api(`/api/import/${encodeURIComponent(item.id)}`, "DELETE");
        notify("Imported list removed.");
        $("check-result").hidden = true;
        await loadLists();
      } catch (error) { showError(error); }
    });
    const subdomains = item.subdomains ? "All entries"
      : item.wildcard_count ? "Wildcard lines only" : "No";
    const view = make("button", "View domains", "secondary small");
    view.type = "button";
    view.addEventListener("click", () => openImportDetail(item.id));
    const buttons = document.createElement("div");
    buttons.className = "row actions";
    buttons.append(view, button);
    return [cell(name, "domain"), cell(item.format), cell(item.count, "num"),
      cell(item.skipped, "num"), cell(subdomains), cell(item.imported_at), cell(buttons)];
  }, "No blocklists imported.");
  if (!$("import-detail").hidden && !data.imports.some((item) => item.id === detailId)) {
    $("import-detail").hidden = true;          // the list was removed
  }
}

async function addDomain(event) {
  event.preventDefault();
  const form = event.target;
  const list = form.dataset.list;
  const input = form.querySelector("input:not([type=checkbox])");
  try {
    const result = await api(`/api/lists/${list}`, "POST",
      { domain: input.value, subdomains: form.querySelector("input[type=checkbox]").checked });
    input.value = "";
    $("check-result").hidden = true;
    notify(`${result.domain} added to the ${list}.${connectionNote(result)}`);
    showConflicts(result.notes);
    await loadLists();
  } catch (error) { showError(error); }
}

async function checkDomain(event) {
  event.preventDefault();
  try {
    const result = await api(`/api/check?domain=${encodeURIComponent($("check-domain").value)}`);
    const box = $("check-result");
    const why = result.explanation || `${result.reason}.`;
    box.textContent = `${result.domain} → ${result.blocked ? "WOULD BE BLOCKED" : "WOULD BE ALLOWED"}. ${why}`;
    box.className = result.blocked ? "check-result blocked" : "check-result";
    box.hidden = false;
  } catch (error) { showError(error); }
}

async function importList(event) {
  event.preventDefault();
  const file = $("import-file").files[0];
  if (!file) return;
  const form = new FormData();
  form.append("file", file);
  form.append("name", $("import-name").value);
  form.append("source_note", $("import-source").value);
  form.append("subdomains", $("import-subdomains").checked);
  try {
    const result = await api("/api/import", "POST", form);
    notify(`Imported ${result.count} domain(s) from ${result.file}; ${result.skipped} line(s) skipped.`);
    event.target.reset();
    await loadLists();
  } catch (error) { showError(error); }
}

// ---------- history -----------------------------------------------------------
async function loadHistory() {
  const params = new URLSearchParams({
    search: $("history-search").value, status: $("history-status").value,
    limit: PAGE_SIZE, offset: historyOffset, checks: $("history-checks").checked,
  });
  const data = await api(`/api/history?${params}`);
  fillTable("history-rows", data.rows, (q) => {
    const reason = document.createElement("div");
    reason.append(q.source, make("small", q.reason));
    return [cell(q.timestamp), cell(originName(q.origin)), cell(q.domain, "domain"), cell(q.qtype),
      cell(q.protocol), cell(badge(q.status)), cell(q.decision || "–"), cell(q.rcode),
      cell(q.response_ms.toFixed(1), "num"), cell(reason, "reason")];
  }, "No matching DNS requests.");
  const last = Math.min(historyOffset + data.rows.length, data.total);
  $("history-count").textContent = data.rows.length
    ? `${historyOffset + 1}–${last} of ${data.total}` : `0 of ${data.total}`;
  $("newer-button").disabled = historyOffset === 0;
  $("older-button").disabled = last >= data.total;
}

function resetHistory() {
  historyOffset = 0;
  loadHistory().catch(showError);
}

async function clearHistory() {
  if (!confirm("Delete the whole query history? This cannot be undone.")) return;
  try {
    await api("/api/history/clear", "POST");
    notify("Query history cleared.");
    resetHistory();
    refreshStatus();
  } catch (error) { showError(error); }
}

// ---------- settings ----------------------------------------------------------
async function loadSettings() {
  const { settings, web_address } = await api("/api/settings");
  $("set-dns-port").value = settings.dns_port;
  $("set-proxy-port").value = settings.proxy_port;
  $("set-upstream").value = settings.upstream_server;
  $("set-upstream-port").value = settings.upstream_port;
  $("set-timeout").value = settings.upstream_timeout;
  $("set-autostart").checked = settings.auto_start;
  $("set-listen").textContent = settings.listen_address;
  $("set-web").textContent = web_address;
}

async function saveSettings(event) {
  event.preventDefault();
  try {
    const result = await api("/api/settings", "POST", {
      dns_port: Number($("set-dns-port").value),
      proxy_port: Number($("set-proxy-port").value),
      upstream_server: $("set-upstream").value,
      upstream_port: Number($("set-upstream-port").value),
      upstream_timeout: Number($("set-timeout").value),
      auto_start: $("set-autostart").checked,
    });
    notify(result.restarted ? "Settings saved. DNS server restarted." : "Settings saved.");
    await loadSettings();
  } catch (error) { showError(error); }
  refreshStatus();
}

// ---------- start-up ----------------------------------------------------------
$("start-button").addEventListener("click", () => serverAction("start"));
$("stop-button").addEventListener("click", () => serverAction("stop"));
$("test-form").addEventListener("submit", runTest);
$("offline-button").addEventListener("click", () => {
  $("test-domain").value = $("offline-button").dataset.domain;
  $("test-type").value = "A";
  $("test-form").requestSubmit();
});
$("quick-block").addEventListener("click", () => quickAdd("blacklist"));
$("quick-allow").addEventListener("click", () => quickAdd("whitelist"));
for (const form of document.querySelectorAll(".add-form")) form.addEventListener("submit", addDomain);
$("check-form").addEventListener("submit", checkDomain);
$("import-form").addEventListener("submit", importList);
$("import-detail-close").addEventListener("click", () => { $("import-detail").hidden = true; });
$("import-detail-search").addEventListener("input", () => {
  detailOffset = 0;
  loadImportDetail().catch(showError);
});
$("import-detail-newer").addEventListener("click", () => {
  detailOffset = Math.max(0, detailOffset - DETAIL_PAGE);
  loadImportDetail().catch(showError);
});
$("import-detail-older").addEventListener("click", () => {
  detailOffset += DETAIL_PAGE;
  loadImportDetail().catch(showError);
});
$("history-search").addEventListener("input", resetHistory);
$("history-status").addEventListener("change", resetHistory);
$("history-checks").addEventListener("change", resetHistory);
$("monitor-search").addEventListener("input", () => loadMonitor().catch(showError));
$("monitor-filter").addEventListener("change", () => loadMonitor().catch(showError));
for (const radio of document.querySelectorAll("input[name=policy]")) {
  radio.addEventListener("change", changePolicy);
}
$("launch-button").addEventListener("click", launchBrowser);
$("verify-button").addEventListener("click", verifyConnection);
$("close-browser-button").addEventListener("click", closeBrowser);
$("legacy-check-button").addEventListener("click", recheckLegacy);
$("clear-button").addEventListener("click", clearHistory);
$("newer-button").addEventListener("click", () => {
  historyOffset = Math.max(0, historyOffset - PAGE_SIZE);
  loadHistory().catch(showError);
});
$("older-button").addEventListener("click", () => {
  historyOffset += PAGE_SIZE;
  loadHistory().catch(showError);
});
$("settings-form").addEventListener("submit", saveSettings);
window.addEventListener("hashchange", showPage);

// Live updates: ask for new data every 2 seconds.
async function tick() {
  if (!document.hidden) {
    await refreshStatus();
    if (!$("history").hidden) {
      await loadHistory().catch(() => {});
      await loadMonitor().catch(() => {});
    }
  }
  setTimeout(tick, 2000);
}

showPage();
tick();

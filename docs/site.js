"use strict";
// Showcase-site script. It only powers (1) the click-to-enlarge screenshots and (2) the
// interactive SIMULATION. The simulation is a demonstration: it runs entirely in this page,
// makes no network requests and is not the real DNSGuard engine.

// ---------- screenshot lightbox ----------------------------------------------------
const lightbox = document.getElementById("lightbox");
const lightboxImage = lightbox.querySelector("img");
for (const image of document.querySelectorAll(".shot img")) {
  image.addEventListener("click", () => {
    lightboxImage.src = image.src;
    lightboxImage.alt = image.alt;
    lightbox.hidden = false;
  });
}
const closeLightbox = () => { lightbox.hidden = true; };
lightbox.addEventListener("click", closeLightbox);
document.addEventListener("keydown", (event) => { if (event.key === "Escape") closeLightbox(); });

// ---------- simulation -----------------------------------------------------------------
const $ = (id) => document.getElementById(id);

// "name" = exact name only; "*.name" = the name AND all of its subdomains.
function parseRules(text) {
  const exact = new Set();
  const subs = new Set();
  for (const raw of text.split("\n")) {
    const line = raw.trim().toLowerCase().replace(/\.$/, "");
    if (!line || line.startsWith("#")) continue;
    if (line.startsWith("*.")) { subs.add(line.slice(2)); exact.add(line.slice(2)); } else { exact.add(line); }
  }
  return { exact, subs };
}

function matchRule(rules, domain) {
  if (rules.exact.has(domain)) return domain;
  const labels = domain.split(".");
  for (let i = 1; i < labels.length; i++) {            // a.b.example.com -> b.example.com -> example.com
    const parent = labels.slice(i).join(".");
    if (rules.subs.has(parent)) return parent;
  }
  return null;
}

// The same order as the real engine: whitelist first, then blacklist, then the policy.
function decide(domain) {
  domain = domain.trim().toLowerCase().replace(/\.$/, "");
  const policy = document.querySelector("input[name=sim-policy]:checked").value;
  const white = matchRule(parseRules($("sim-white").value), domain);
  const black = matchRule(parseRules($("sim-black").value), domain);
  if (white) return { blocked: false, label: "Allowed by whitelist",
    why: `'${white}' is on the whitelist, and the whitelist always wins${black ? ` (it overrides the blacklist entry '${black}')` : ""}.` };
  if (black) return { blocked: true, label: "Blocked by blacklist", why: `'${black}' is on the blacklist.` };
  if (policy === "deny") return { blocked: true, label: "Blocked by Default Deny policy",
    why: "The name is on no list, and Default Deny blocks everything that is not whitelisted. It is not forwarded upstream." };
  return { blocked: false, label: "Allowed by default", why: "The name is on no list, and Default Allow permits it. It would be forwarded to the upstream resolver." };
}

function setStep(id, text, cls) {
  const small = $(id);
  small.textContent = text;
  small.parentElement.className = `step ${cls || "on"}`;
}

function resolve(domain) {
  domain = domain.trim();
  if (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)+\.?$/i.test(domain)) {
    $("sim-why").textContent = "Enter a domain name such as www.example.test.";
    return;
  }
  const result = decide(domain);
  setStep("sim-s1", `CONNECT ${domain}:443`);
  setStep("sim-s2", result.label, result.blocked ? "block" : "good");
  setStep("sim-s3", result.blocked ? "NXDOMAIN → proxy refuses" : "address returned → proxy connects", result.blocked ? "block" : "good");
  $("sim-why").textContent = result.why;
}

// Pretend open connections, re-checked with the same function (live enforcement).
const TUNNELS = ["www.example.test", "docs.example.test", "www.ads.example.test", "news.school.example.test"];
function drawTunnels(closed = new Set()) {
  $("sim-tunnels").replaceChildren(...TUNNELS.map((name) => {
    const item = document.createElement("li");
    const label = document.createElement("span");
    const state = document.createElement("span");
    label.textContent = name;
    state.className = "st";
    state.textContent = closed.has(name) ? "CLOSED" : "OPEN";
    if (closed.has(name)) item.className = "closed";
    item.append(label, state);
    return item;
  }));
}
let closedNow = new Set();
function applyRules() {
  const newlyClosed = [];
  for (const name of TUNNELS) {
    if (!closedNow.has(name) && decide(name).blocked) { closedNow.add(name); newlyClosed.push(name); }
  }
  drawTunnels(closedNow);
  $("sim-log").textContent = newlyClosed.length
    ? `Closed ${newlyClosed.length} open connection(s): ${newlyClosed.join(", ")}. The others stay open.`
    : "Nothing to close: every open connection is still allowed.";
}

$("sim-form").addEventListener("submit", (event) => { event.preventDefault(); resolve($("sim-domain").value); });
$("sim-apply").addEventListener("click", applyRules);
for (const input of document.querySelectorAll("input[name=sim-policy]")) {
  input.addEventListener("change", () => { closedNow = new Set(); drawTunnels(); $("sim-log").textContent = "Policy changed: press Apply rules to re-check the open connections."; resolve($("sim-domain").value); });
}
for (const name of ["www.ads.example.test", "tracker.example.test", "www.tracker.example.test", "docs.example.test",
                    "www.docs.example.test", "news.school.example.test", "random.example.test"]) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = name;
  button.addEventListener("click", () => { $("sim-domain").value = name; resolve(name); });
  $("sim-presets").append(button);
}
drawTunnels();
resolve($("sim-domain").value);

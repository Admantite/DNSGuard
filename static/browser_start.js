"use strict";
// The start page of the protected browser: ask DNSGuard whether the lookup
// for our made-up name really arrived (and came from the proxy).

const name = document.body.dataset.name;
const result = document.getElementById("start-result");
document.getElementById("dashboard-link").href = `${location.origin}/`;

async function check() {
  for (let attempt = 0; attempt < 15; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, 700));
    try {
      const reply = await fetch(`/api/browser/check?name=${encodeURIComponent(name)}`);
      if ((await reply.json()).seen) {
        result.textContent = "VERIFIED: a lookup made by this window reached DNSGuard through the proxy.";
        result.className = "guide-result good";
        return;
      }
    } catch { break; }
  }
  result.textContent = "NOT VERIFIED: the lookup from this window did not reach DNSGuard. " +
    "Is the DNSGuard window still open and the proxy running? Close this window and use Launch DNSGuard Edge on the dashboard.";
  result.className = "guide-result bad";
}

check();

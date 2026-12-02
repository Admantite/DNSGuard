"""The Flask dashboard: one web page plus a small JSON API.

Protection for a local web app:
  * Host header check  - stops "DNS rebinding", where a malicious website
                         points its own domain at 127.0.0.1.
  * Secret token       - every action that CHANGES something needs a random
                         token that only our own page can read (stops CSRF).
  * Origin check       - actions sent by other websites are refused.
  * Security headers   - no framing (clickjacking) and no outside scripts.
"""

import hmac
import secrets
from datetime import datetime
from pathlib import Path

from dnslib import QTYPE, RCODE, DNSRecord
from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from . import config, dns_client
from .browser_proxy import BrowserProxy, DNSGuardResolver
from .database import ORIGIN_BROWSER, ORIGIN_DASHBOARD
from .dns_server import (BROWSER_CHECK_NAME, OFFLINE_DOMAIN, OFFLINE_IPV4, SOURCE_OFFLINE,
                         new_check_name)
from .domains import MAX_FILE_BYTES, DomainError, RuleConflict, normalize_domain
from .edge_launcher import EdgeLauncher, LauncherError
from .legacy_check import LegacyDNS

BASE_DIR = Path(__file__).resolve().parent.parent
TEST_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "PTR", "SRV", "CAA", "HTTPS")


def run_test_query(dns_server, query_log, domain, qtype, protocol):
    """Send a REAL DNS packet to our own listening socket and report the reply.

    This function never calls the blacklist check itself. The status shown is
    the one the DNS server logged for exactly this packet.
    """
    if not dns_server.running:
        raise DomainError("The DNS server is stopped. Press 'Start DNSGuard' first.")
    host, port = dns_server.addresses[0], dns_server.port
    timeout = dns_server.settings["upstream_timeout"] * 2 + 2
    packet = DNSRecord.question(domain, qtype)
    result = {"domain": domain, "type": qtype, "protocol": protocol,
              "server": f"{host}:{port}", "answers": []}
    before = query_log.last_id()
    try:
        reply = dns_client.query(packet, host, port, protocol, timeout)
    except dns_client.DNSClientError as error:
        return {**result, "status": "failed", "rcode": "NO REPLY",
                "reason": f"The local DNS server gave no usable reply: {error}",
                "source": "-"}

    answer = reply["record"]
    used = reply["protocol"]
    entry = query_log.find(before, reply["local_port"], packet.header.id, used)
    # Remember in the history that this query came from the dashboard's Test button.
    query_log.label_origin(before, reply["local_port"], packet.header.id, used,
                           ORIGIN_DASHBOARD)
    result.update({
        "protocol": used,
        "retried_over_tcp": reply["retried_over_tcp"],
        "rcode": str(RCODE.get(answer.header.rcode)),
        "answers": [{"name": str(rr.rname).rstrip("."), "type": str(QTYPE.get(rr.rtype)),
                     "ttl": rr.ttl, "data": str(rr.rdata)[:500]} for rr in answer.rr],
        "size": len(reply["data"]),
    })
    if entry:
        result.update({key: entry[key] for key in
                       ("status", "source", "reason", "response_ms", "decision")})
        result["offline"] = entry["source"] == SOURCE_OFFLINE
    else:
        result.update({"status": "unknown", "source": "-",
                       "reason": "A reply arrived but no matching log entry was found."})
    return result


def create_app(settings_path, store, query_log, dns_server, web_port=config.WEB_PORT,
               proxy=None, launcher=None, legacy=None):
    # Defaults are harmless: a proxy that has not started, an "Edge launcher" that can
    # find nothing (so a test can never open a real browser), and a legacy check that
    # never looks at Windows. app.py passes the real ones.
    if proxy is None:
        proxy = BrowserProxy(DNSGuardResolver(dns_server, query_log),
                             dns_server.settings["proxy_port"], permit=dns_server.permits)
    if launcher is None:
        launcher = EdgeLauncher(Path(settings_path).parent / "edge-profile",
                                proxy.port, web_port, finder=lambda: None)
    if legacy is None:
        legacy = LegacyDNS()
    browser = {"name": None, "verified_at": None}   # the latest connection check
    app = Flask(__name__, template_folder=str(BASE_DIR / "templates"),
                static_folder=str(BASE_DIR / "static"))
    app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_BYTES + 64 * 1024
    token = secrets.token_hex(32)
    app.config["API_TOKEN"] = token
    allowed_hosts = {f"127.0.0.1:{web_port}", f"localhost:{web_port}"}
    allowed_origins = {f"http://{host}" for host in allowed_hosts}

    # ----- security checks run before every request -------------------------
    @app.before_request
    def protect():
        if request.host.lower() not in allowed_hosts:
            return jsonify(error="Request refused: unexpected Host header."), 403
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("Origin")
            if origin is not None and origin not in allowed_origins:
                return jsonify(error="Request refused: it came from another website."), 403
            sent = request.headers.get("X-DNSGuard-Token", "")
            if not hmac.compare_digest(sent.encode(), token.encode()):
                return jsonify(error="Security token missing or old. Reload the page."), 403

    @app.after_request
    def security_headers(response):
        # img-src also allows the made-up names used by the browser connection check.
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data: http://*.verify.dnsguard.test; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    # ----- errors become short JSON messages --------------------------------
    @app.errorhandler(DomainError)
    @app.errorhandler(config.ConfigError)
    def bad_input(error):
        return jsonify(error=str(error)), 400

    @app.errorhandler(HTTPException)
    def http_error(error):
        message = ("The file is larger than 5 MB." if error.code == 413
                   else error.description)
        return jsonify(error=message), error.code

    @app.errorhandler(Exception)
    def unexpected(error):
        app.logger.error("Dashboard error", exc_info=error)
        return jsonify(error="Unexpected error. See the DNSGuard window for details."), 500

    def rules_changed():
        """Call after EVERY change to the lists or the policy (the change must already be
        saved). Open proxy connections are checked again and closed if no longer allowed."""
        return proxy.enforce()

    def body():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise DomainError("Expected a JSON object.")
        return data

    # ----- page and status --------------------------------------------------
    @app.get("/")
    def index():
        return render_template("index.html", token=token, offline_domain=OFFLINE_DOMAIN,
                               offline_ip=OFFLINE_IPV4, types=TEST_TYPES)

    @app.get("/api/ping")
    def ping():
        return jsonify(app="DNSGuard")

    def server_state():
        settings = dns_server.settings
        hosts, port = dns_server.listen_target()
        return {
            "running": dns_server.running,
            "address": " and ".join(dns_server.addresses or hosts),
            "port": dns_server.port if dns_server.running else port,
            "upstream": f"{settings['upstream_server']}:{settings['upstream_port']}",
            "error": dns_server.last_error,
        }

    def proxy_state():
        return {"running": proxy.running, "address": "127.0.0.1", "port": proxy.port,
                "error": proxy.last_error, "active": len(proxy.connections())}

    def browser_state():
        """Three separate facts: proxy running, browser launched, connection verified."""
        launched = launcher.running
        if not launched:
            browser.update(name=None, verified_at=None)
        elif (browser["name"] and not browser["verified_at"]
                and query_log.seen(browser["name"], ORIGIN_BROWSER)):
            browser["verified_at"] = datetime.now().strftime("%H:%M:%S")
        return {**launcher.info(), "launched": launched,
                "verified": bool(browser["verified_at"]) and proxy.running and dns_server.running,
                "verified_at": browser["verified_at"],
                "checking": bool(browser["name"] and not browser["verified_at"])}

    @app.get("/api/status")
    def status():
        return jsonify(server=server_state(), proxy=proxy_state(), browser=browser_state(),
                       policy=dns_server.settings["policy"], stats=query_log.stats(),
                       legacy={"detected": legacy.detected, "note": legacy.note})

    @app.post("/api/server/<action>")
    def control(action):
        """Start or stop DNSGuard: the DNS server and the browser proxy together."""
        if action == "start":
            try:
                dns_server.start()
            except RuntimeError as error:
                return jsonify(error=str(error), server=server_state()), 409
            try:
                proxy.start()
            except RuntimeError:
                pass                       # shown in the Browser Protection panel
        elif action == "stop":
            proxy.stop()
            dns_server.stop()
        else:
            return jsonify(error="Unknown action."), 404
        return jsonify(server=server_state(), proxy=proxy_state())

    # ----- Filtering policy (Default Allow / Default Deny) ----------------------
    @app.post("/api/policy")
    def change_policy():
        """Switch the policy. The DNS server reads it for every request, so the change
        applies to the next DNS request; nothing is restarted."""
        wanted = body().get("policy")
        if wanted not in config.POLICIES:
            raise DomainError("Policy must be 'default_allow' or 'default_deny'.")
        new = config.validate({**dns_server.settings, "policy": wanted}, web_port)
        config.write_json(settings_path, new)       # saved first: it survives a restart
        dns_server.settings = new
        return jsonify(policy=new["policy"], disconnected=rules_changed())

    # ----- Browser Protection (the dedicated Edge window) -----------------------
    @app.post("/api/browser/launch")
    def launch_browser():
        if not (dns_server.running and proxy.running):
            return jsonify(error="DNSGuard is not fully running. Press Start DNSGuard "
                                 "first (the DNS server and the browser proxy must both be "
                                 "running)."), 409
        browser.update(name=new_check_name(), verified_at=None)
        try:
            launcher.launch(browser["name"])
        except LauncherError as error:
            browser.update(name=None)
            return jsonify(error=str(error)), 409
        return jsonify(browser=browser_state())

    @app.post("/api/browser/verify")
    def verify_browser():
        """Opens a fresh check tab in the protected browser. The result is shown on
        the dashboard only when that tab's lookup REALLY arrived at DNSGuard."""
        if not (dns_server.running and proxy.running):
            return jsonify(error="DNSGuard is not fully running. Press Start DNSGuard."), 409
        browser.update(name=new_check_name(), verified_at=None)
        try:
            launcher.open_check_tab(browser["name"])
        except LauncherError as error:
            browser.update(name=None)
            return jsonify(error=str(error)), 409
        return jsonify(browser=browser_state())

    @app.post("/api/browser/close")
    def close_browser():
        was_open = launcher.close()
        browser.update(name=None, verified_at=None)
        return jsonify(closed=was_open, browser=browser_state())

    @app.get("/browser-start")
    def browser_start():
        """The first page of the protected browser. Its picture asks for a made-up name;
        the lookup can only reach DNSGuard if this browser really uses the proxy."""
        name = request.args.get("name", "").lower()
        if not BROWSER_CHECK_NAME.match(name):
            return "Invalid check name.", 400
        return render_template("browser_start.html", name=name)

    @app.get("/api/browser/check")
    def browser_check():
        name = request.args.get("name", "").lower()
        if not BROWSER_CHECK_NAME.match(name):
            raise DomainError("Invalid check name.")
        return jsonify(seen=query_log.seen(name, ORIGIN_BROWSER))

    @app.post("/api/legacy/check")
    def legacy_check():
        """Read-only: is Windows still set to a local DNS server (127.0.0.1 or ::1)?"""
        return jsonify(detected=legacy.recheck())

    # ----- Test Domain ------------------------------------------------------
    @app.post("/api/test")
    def test_domain():
        data = body()
        domain = normalize_domain(data.get("domain"), min_labels=1)
        qtype = str(data.get("type", "A")).upper()
        protocol = str(data.get("protocol", "UDP")).upper()
        if qtype not in TEST_TYPES:
            raise DomainError("Unsupported record type.")
        if protocol not in ("UDP", "TCP"):
            raise DomainError("Protocol must be UDP or TCP.")
        result = run_test_query(dns_server, query_log, domain, qtype, protocol)
        # Extra help only: the status above comes from the real DNS exchange.
        result["explanation"] = store.check(domain, dns_server.settings["policy"])["explanation"]
        return jsonify(result)

    # ----- domain lists -----------------------------------------------------
    @app.get("/api/lists")
    def lists():
        return jsonify(store.snapshot())

    @app.get("/api/check")
    def check():
        domain = normalize_domain(request.args.get("domain", ""), min_labels=1)
        return jsonify(store.check(domain, dns_server.settings["policy"]))

    @app.post("/api/lists/<list_name>")
    def add_domain(list_name):
        data = body()
        subdomains = data.get("subdomains", False)
        if not isinstance(subdomains, bool):
            raise DomainError("subdomains must be true or false.")
        domain = store.add(list_name, data.get("domain"), subdomains)
        return jsonify(domain=domain, notes=store.conflict_notes(list_name, domain),
                       disconnected=rules_changed())

    @app.delete("/api/lists/<list_name>")
    def remove_domain(list_name):
        domain = store.remove(list_name, body().get("domain"))
        return jsonify(domain=domain, disconnected=rules_changed())

    @app.post("/api/import")
    def import_list():
        upload = request.files.get("file")
        if upload is None or not upload.filename:
            raise DomainError("Choose a text file to import.")
        if not upload.filename.lower().endswith((".txt", ".hosts", ".list")) \
                and upload.filename.lower() != "hosts":
            raise DomainError("Please choose a .txt, .list or hosts file.")
        content = upload.stream.read(MAX_FILE_BYTES + 1)
        info = store.import_list(
            request.form.get("name", ""), upload.filename, content,
            request.form.get("subdomains") == "true", request.form.get("source_note", ""))
        return jsonify({**info, "disconnected": rules_changed()})

    @app.get("/api/import/<import_id>/domains")
    def import_domains(import_id):
        limit = min(max(request.args.get("limit", 100, type=int), 1), 500)
        offset = min(max(request.args.get("offset", 0, type=int), 0), 10**9)
        return jsonify(store.import_domains(
            import_id, request.args.get("search", "")[:253], offset, limit,
            dns_server.settings["policy"]))

    @app.delete("/api/import/<import_id>")
    def remove_import(import_id):
        store.remove_import(import_id)
        return jsonify(ok=True, disconnected=rules_changed())

    # ----- Live Domain Monitor ---------------------------------------------------
    def monitor_rows(search, wanted, limit):
        """One row per domain: DNS history (from the database) next to the connections that
        are open RIGHT NOW (from the proxy), plus what the rules say about it today."""
        open_now = {}
        for item in proxy.connections():
            entry = open_now.setdefault(item["host"], {"count": 0, "addresses": set()})
            entry["count"] += 1
            entry["addresses"].add(item["address"])
        history = query_log.domain_summary(search, 1000)
        seen = {row["domain"] for row in history}
        for host in open_now:       # an open connection whose history was cleared
            if host not in seen and search in host:
                history.append({"domain": host, "total": 0, "allowed": 0, "blocked": 0,
                                "failed": 0, "last_seen": ""})
        rows = []
        for row in history:
            domain = row["domain"]
            active = open_now.get(domain, {"count": 0, "addresses": set()})
            decision = dns_server.decision_for(domain)
            row["addresses"] = sorted(set(proxy.resolver.recent_addresses(domain))
                                      | active["addresses"])
            row["active"] = active["count"]
            row["decision"] = {key: decision[key] for key in
                               ("blocked", "decision", "reason", "matched", "list")}
            if (wanted == "active" and not row["active"]) \
                    or (wanted == "blocked" and not decision["blocked"]) \
                    or (wanted == "allowed" and decision["blocked"]):
                continue
            rows.append(row)
        rows.sort(key=lambda row: -row["active"])      # open connections first
        return rows[:limit]

    @app.get("/api/monitor")
    def monitor():
        wanted = request.args.get("filter", "all")
        if wanted not in ("all", "active", "blocked", "allowed"):
            raise DomainError("Unknown filter.")
        limit = min(max(request.args.get("limit", 200, type=int), 1), 500)
        rows = monitor_rows(request.args.get("search", "").strip().lower()[:253], wanted, limit)
        return jsonify(rows=rows, policy=dns_server.settings["policy"],
                       active_total=len(proxy.connections()))

    @app.post("/api/monitor/action")
    def monitor_action():
        """Block, Allow, Reset or Disconnect one domain. Every rule change is saved first
        and then enforced on the open connections at once."""
        data = body()
        action = data.get("action")
        if action not in ("block", "allow", "reset", "disconnect"):
            raise DomainError("Action must be block, allow, reset or disconnect.")
        policy = dns_server.settings["policy"]
        domain = data.get("domain")
        if action == "disconnect":
            name = normalize_domain(domain, min_labels=1)
            closed = proxy.disconnect(name)
            return jsonify(message=f"Closed {closed} open connection(s) to {name}. "
                                   "The rules were not changed.",
                           disconnected=closed, removed=[], added=[], notes=[],
                           decision=dns_server.decision_for(name))
        try:
            result = getattr(store, action)(domain, policy)
        except RuleConflict as error:
            return jsonify(error=str(error), conflict=True), 409
        result["disconnected"] = rules_changed()
        if result["disconnected"]:
            result["message"] += f" Closed {result['disconnected']} open connection(s)."
        return jsonify(result)

    # ----- history ----------------------------------------------------------
    @app.get("/api/history")
    def history():
        wanted = request.args.get("status", "")
        if wanted not in ("", "allowed", "blocked", "failed"):
            raise DomainError("Unknown status filter.")
        limit = min(max(request.args.get("limit", 100, type=int), 1), 500)
        offset = min(max(request.args.get("offset", 0, type=int), 0), 10**9)
        total, rows = query_log.history(
            wanted, request.args.get("search", "").strip()[:253], limit, offset,
            include_checks=request.args.get("checks") == "true")
        return jsonify(total=total, rows=rows)

    @app.post("/api/history/clear")
    def clear_history():
        query_log.clear()
        return jsonify(ok=True)

    # ----- settings ---------------------------------------------------------
    @app.get("/api/settings")
    def get_settings():
        return jsonify(settings=dns_server.settings, web_address=f"127.0.0.1:{web_port}")

    @app.post("/api/settings")
    def save_settings():
        old = dict(dns_server.settings)
        new = config.validate({**old, **body()}, web_port)
        # Restart only what has to change.
        restart_dns = dns_server.running and any(
            old[key] != new[key] for key in ("listen_address", "dns_port"))
        restart_proxy = proxy.running and old["proxy_port"] != new["proxy_port"]
        dns_was, proxy_was = dns_server.running, proxy.running
        if restart_dns:
            dns_server.stop()
        if restart_proxy:
            proxy.stop()
        dns_server.settings = new
        proxy.port = launcher.proxy_port = new["proxy_port"]
        try:
            if restart_dns:
                dns_server.start()
            if restart_proxy:
                proxy.start()
        except RuntimeError as error:       # go back to what worked before
            dns_server.stop()
            proxy.stop()
            dns_server.settings = old
            proxy.port = launcher.proxy_port = old["proxy_port"]
            for service, was_running in ((dns_server, dns_was), (proxy, proxy_was)):
                if was_running:
                    try:
                        service.start()
                    except RuntimeError:
                        pass                # the dashboard shows the reason
            return jsonify(error=f"{error} Your old settings were kept."), 409
        config.write_json(settings_path, new)
        return jsonify(settings=new, restarted=restart_dns or restart_proxy)

    return app

"""DNSGuard - start here.

    python app.py                 start DNSGuard and open the dashboard
    python app.py --no-browser    start without opening the browser
"""

import argparse
import json
import logging
import os
import socket
import sys
import threading
import urllib.request
import webbrowser
from pathlib import Path

from werkzeug.serving import ThreadedWSGIServer

from dnsguard import __version__, config
from dnsguard.browser_proxy import BrowserProxy, DNSGuardResolver
from dnsguard.database import QueryLog
from dnsguard.dns_server import DNSServer
from dnsguard.domains import DomainError, DomainStore
from dnsguard.edge_launcher import EdgeLauncher, find_edge
from dnsguard.legacy_check import LegacyDNS, windows_uses_local_dns
from dnsguard.web import create_app

BASE_DIR = Path(__file__).resolve().parent


def lock_single_instance(lock_path):
    """Lock a file so that only one DNSGuard can use this data folder.
    Windows releases the lock automatically when the program ends (even after
    a crash). Returns the open file, or None if another copy holds it."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(lock_path, "a+")
    try:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return None
    return handle


class LocalWebServer(ThreadedWSGIServer):
    """The web server, but it refuses to share its port with another program.
    (By default Windows would let two programs listen on the same port.)"""

    allow_reuse_address = False
    daemon_threads = True

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def dnsguard_is_at(url):
    """Is the program already using the web port another DNSGuard?"""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url + "/api/ping", timeout=2) as reply:
            return json.load(reply).get("app") == "DNSGuard"
    except (OSError, ValueError, AttributeError):
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(description="DNSGuard local DNS sinkhole")
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser")
    parser.add_argument("--web-port", type=int, default=config.WEB_PORT)
    parser.add_argument("--config", type=Path, default=BASE_DIR / "config.json")
    parser.add_argument("--data-dir", type=Path, default=BASE_DIR / "data")
    # Exists so that automated tests never open a real Edge window and never run
    # the read-only Windows check.
    parser.add_argument("--no-system-checks", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    url = f"http://{config.WEB_HOST}:{args.web_port}"

    def show_dashboard():
        if not args.no_browser:
            webbrowser.open(url)

    # 1) Only one copy at a time.
    lock = lock_single_instance(args.data_dir / "dnsguard.lock")
    if lock is None:
        print(f"DNSGuard is already running. Dashboard: {url}")
        show_dashboard()
        return 0

    # 2) Load settings, lists and the query history. (An old config.json from the
    #    version with the system-wide Protection Mode is cleaned up first.)
    try:
        migration_note = config.migrate_old_config(args.config)
        settings = config.load(args.config, args.web_port)
        store = DomainStore(args.data_dir / "lists.json")
        query_log = QueryLog(args.data_dir / "queries.db")
    except (config.ConfigError, DomainError, OSError) as error:
        print(f"ERROR: {error}")
        return 1
    except Exception as error:      # for example a damaged database file
        print(f"ERROR: Could not open the query history: {error}")
        return 1

    # 3) Reserve the dashboard port.
    dns_server = DNSServer(store, query_log, settings)
    proxy = BrowserProxy(DNSGuardResolver(dns_server, query_log), settings["proxy_port"],
                         permit=dns_server.permits)
    launcher = EdgeLauncher(args.data_dir / "edge-profile", settings["proxy_port"],
                            args.web_port,
                            finder=(lambda: None) if args.no_system_checks else find_edge)
    # Read-only look: is Windows still set to the old local DNS server (127.0.0.1)?
    legacy = LegacyDNS(None if args.no_system_checks else windows_uses_local_dns,
                       migration_note)
    legacy.recheck()
    app = create_app(args.config, store, query_log, dns_server, args.web_port,
                     proxy, launcher, legacy)
    logging.getLogger("werkzeug").setLevel(logging.ERROR)   # hide per-request noise
    try:
        web_server = LocalWebServer(config.WEB_HOST, args.web_port, app)
    except (OSError, SystemExit):   # Werkzeug exits by itself if the port is busy
        if dnsguard_is_at(url):
            print(f"Another copy of DNSGuard is already running at {url}")
            show_dashboard()
            return 0
        print(f"ERROR: Port {args.web_port} is being used by another program, so the "
              "dashboard cannot start.\nClose that program and try again.")
        return 1

    # 4) Start the DNS server.
    print("=" * 62)
    print(f" DNSGuard {__version__}")
    print(f" Dashboard : {url}")
    if settings["auto_start"]:
        try:
            dns_server.start()
            print(f" DNS server: {' and '.join(dns_server.addresses)} port {dns_server.port} "
                  "(UDP and TCP)")
        except RuntimeError as error:
            print(f" DNS server did NOT start: {error}")
        try:
            proxy.start()
            print(f" Browser proxy: 127.0.0.1 port {proxy.port} (SOCKS5)")
        except RuntimeError as error:
            print(f" Browser proxy did NOT start: {error}")
    else:
        print(" DNS server and proxy: stopped (press Start in the dashboard)")
    print(" Only the DNSGuard Edge window is protected, not the whole laptop.")
    print(" Both services accept connections from THIS computer only.")
    if migration_note:
        print(f"\n NOTE: {migration_note}")
    if legacy.detected:
        print("\n *** WARNING: Windows still seems to use a local DNS server (127.0.0.1 or ::1)")
        print(" from the retired Protection Mode. DNSGuard no longer listens on port 53, so")
        print(" websites may not open in your normal programs. DNSGuard did NOT change this.")
        print(" To go back to automatic DNS, follow the steps in RESTORE_MY_DNS.txt.")
    print(" Keep this window open. Press Ctrl+C to stop DNSGuard.")
    print("=" * 62, flush=True)

    # 5) Serve the dashboard until Ctrl+C. (No debug mode, no auto-reload.)
    # The server runs in a thread so that Ctrl+C works reliably on Windows.
    thread = threading.Thread(target=web_server.serve_forever, daemon=True)
    thread.start()
    show_dashboard()
    try:
        while thread.is_alive():
            thread.join(0.5)
    except KeyboardInterrupt:
        print("\nStopping DNSGuard...")
    finally:
        # The protected Edge only works while the proxy runs, so close it too
        # (this closes only the window that DNSGuard started).
        if launcher.close():
            print("Closed the DNSGuard Edge window.")
        web_server.shutdown()
        web_server.server_close()
        proxy.stop()
        dns_server.stop()
        lock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

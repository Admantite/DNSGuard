"""Settings: stored in config.json and checked before they are used."""

import ipaddress
import json
import os
from pathlib import Path

POLICY_ALLOW = "default_allow"    # allow everything except the blacklist
POLICY_DENY = "default_deny"      # block everything except the whitelist
POLICIES = (POLICY_ALLOW, POLICY_DENY)

DEFAULTS = {
    "policy": POLICY_ALLOW,         # the filtering policy (can be changed on the dashboard)
    "listen_address": "127.0.0.1",  # only loopback (this computer) is allowed
    "dns_port": 53535,              # the DNS server (never port 53: that needs extra rights)
    "proxy_port": 1080,             # the browser proxy (SOCKS5)
    "upstream_server": "1.1.1.1",   # real resolver for permitted domains
    "upstream_port": 53,
    "upstream_timeout": 3.0,        # seconds
    "auto_start": True,             # start the DNS server and proxy when the app opens
}

WEB_HOST = "127.0.0.1"
WEB_PORT = 8080
OLD_PORT = 53                       # used by the retired system-wide Protection Mode


class ConfigError(ValueError):
    """A setting has a value that DNSGuard cannot safely use."""


def write_json(path, data):
    """Save JSON safely: write a temporary file first, then swap it in.
    A crash in the middle can therefore never leave a half-written file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(temp, path)


def _port(value, name):
    # bool is a kind of int in Python, so reject it explicitly.
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ConfigError(f"{name} must be a whole number from 1 to 65535.")
    return value


def validate(settings, web_port=WEB_PORT):
    """Return a clean copy of the settings, or raise ConfigError."""
    if not isinstance(settings, dict):
        raise ConfigError("Settings must be a JSON object.")
    unknown = set(settings) - set(DEFAULTS)
    if unknown:
        raise ConfigError("Unknown setting(s): " + ", ".join(sorted(unknown)))
    clean = {**DEFAULTS, **settings}

    if clean["policy"] not in POLICIES:
        raise ConfigError("policy must be 'default_allow' or 'default_deny'.")

    try:
        listen = ipaddress.IPv4Address(str(clean["listen_address"]).strip())
    except ValueError:
        raise ConfigError("Listen address must be an IPv4 address such as 127.0.0.1.")
    if not listen.is_loopback:
        raise ConfigError("For safety, DNSGuard only listens on this computer (127.x.x.x).")
    clean["listen_address"] = str(listen)

    clean["dns_port"] = _port(clean["dns_port"], "DNS port")
    if clean["dns_port"] == OLD_PORT:
        raise ConfigError("DNSGuard no longer uses port 53. Choose another DNS port, "
                          "for example 53535.")
    clean["proxy_port"] = _port(clean["proxy_port"], "Proxy port")
    if clean["proxy_port"] == OLD_PORT:
        raise ConfigError("The proxy cannot use port 53. Use 1080 or another free port.")
    for name, port in (("DNS port", clean["dns_port"]), ("Proxy port", clean["proxy_port"])):
        if port == web_port:
            raise ConfigError(f"{name} cannot be {web_port}; the dashboard uses it.")
    if clean["dns_port"] == clean["proxy_port"]:
        raise ConfigError("The DNS port and the proxy port must be different.")
    clean["upstream_port"] = _port(clean["upstream_port"], "Upstream port")

    try:
        upstream = ipaddress.ip_address(str(clean["upstream_server"]).strip())
    except ValueError:
        raise ConfigError("Upstream server must be an IP address, for example 1.1.1.1.")
    if upstream.is_unspecified or upstream.is_multicast or str(upstream) == "255.255.255.255":
        raise ConfigError("That upstream address cannot be used as a DNS server.")
    clean["upstream_server"] = str(upstream)

    # Forwarding to ourselves would create an endless loop.
    if upstream.is_loopback and clean["upstream_port"] in (clean["dns_port"], OLD_PORT):
        raise ConfigError("The upstream server cannot be DNSGuard itself (forwarding loop).")

    timeout = clean["upstream_timeout"]
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.5 <= timeout <= 10:
        raise ConfigError("Upstream timeout must be between 0.5 and 10 seconds.")
    clean["upstream_timeout"] = float(timeout)

    if not isinstance(clean["auto_start"], bool):
        raise ConfigError("auto_start must be true or false.")
    return clean


def migrate_old_config(path):
    """Older DNSGuard versions saved a "mode" setting (Test Mode / Protection Mode).
    That system-wide Protection Mode is gone. This removes the old setting from
    config.json after keeping a copy of the old file next to it.

    Returns "" when nothing had to change, otherwise a sentence for the user.
    Never touches Windows; it only rewrites DNSGuard's own config file."""
    path = Path(path)
    if not path.exists():
        return ""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return ""                       # load() will report the real problem
    if not isinstance(data, dict) or "mode" not in data:
        return ""
    copy = path.with_name(path.name + ".old")
    if not copy.exists():
        copy.write_bytes(path.read_bytes())
    was_protection = data.pop("mode") == "protection"
    write_json(path, data)
    note = f"The old setting was removed from {path.name} (a copy is in {copy.name})."
    if was_protection:
        note = ("Your config used the old system-wide Protection Mode, which has been "
                "retired. " + note)
    return note


def load(path, web_port=WEB_PORT):
    """Read config.json. A missing file is created with the default values."""
    path = Path(path)
    if not path.exists():
        write_json(path, DEFAULTS)
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as error:
        raise ConfigError(f"Cannot read {path}: {error}")
    return validate(data, web_port)

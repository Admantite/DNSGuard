"""Warns if Windows is still set to use a local DNS server (the retired Protection Mode).

Older DNSGuard versions asked you to set the Windows DNS server to 127.0.0.1 and
::1. DNSGuard no longer listens on port 53, so if that setting is still there,
websites will not open in your ordinary programs. This file only LOOKS (it reads
the output of the built-in `ipconfig /all`). It never changes any setting.
"""

import os
import re
import subprocess

# 127.0.0.1 or ::1 standing alone (so fe80::1 or 127.0.0.10 do not count)
LOCAL_DNS = re.compile(r"(?<![0-9A-Fa-f:.])(127\.0\.0\.1|::1)(?![0-9A-Fa-f:.])")


def windows_uses_local_dns():
    """True if `ipconfig /all` lists 127.0.0.1 or ::1 (normally as a DNS server)."""
    program = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "ipconfig.exe")
    try:
        result = subprocess.run([program, "/all"], capture_output=True, text=True, timeout=15,
                                errors="replace",
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return False
    return bool(LOCAL_DNS.search(result.stdout))


class LegacyDNS:
    """Remembers the latest answer. With no `probe` it never looks at anything."""

    def __init__(self, probe=None, note=""):
        self.probe = probe
        self.note = note              # what the config migration did, if anything
        self.detected = False

    def recheck(self):
        self.detected = bool(self.probe and self.probe())
        return self.detected

"""Starts and closes ONE separate Microsoft Edge window that uses DNSGuard's proxy.

What this file does:
  * finds the installed msedge.exe (in the normal install folders only)
  * starts Edge with its OWN profile folder (belonging to DNSGuard, never your
    normal Edge profile) and a command-line option that sends website traffic to
    the local proxy  socks5://127.0.0.1:<port>
  * closes only that one Edge process again

What it never does: change Windows or Edge settings, touch your normal Edge
profile, use the registry, use a shell, run administrator commands, switch off
certificate checks or the browser sandbox, or kill other Edge processes.
The dashboard cannot send commands here. It can only say "launch", "check" or "close".
"""

import ctypes
import os
import re
import subprocess
from pathlib import Path
from urllib.parse import quote

from .dns_server import BROWSER_CHECK_NAME

PROXY_HOST = "127.0.0.1"
VERSION_FOLDER = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
WM_CLOSE = 0x0010            # the message Windows sends when you press the X button


class LauncherError(Exception):
    """Edge could not be found or started. The text is shown on the dashboard."""


def find_edge():
    """The path of msedge.exe in one of the normal install folders, or None."""
    for variable in ("ProgramFiles(x86)", "ProgramFiles", "LocalAppData"):
        root = os.environ.get(variable)
        if root:
            candidate = Path(root) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
            if candidate.is_file():
                return candidate
    return None


def edge_version(exe):
    """The newest version number among the folders next to msedge.exe (just a look)."""
    try:
        versions = [folder.name for folder in exe.parent.iterdir()
                    if folder.is_dir() and VERSION_FOLDER.match(folder.name)]
    except OSError:
        return None
    return max(versions, key=lambda text: tuple(map(int, text.split(".")))) if versions else None


def normal_edge_folder():
    """Where your everyday Edge keeps its profile. DNSGuard must never use it."""
    return Path(os.environ.get("LocalAppData", "")) / "Microsoft" / "Edge"


def start_page_url(web_port, check_name):
    """The only page the protected browser is ever told to open: DNSGuard's own."""
    if not BROWSER_CHECK_NAME.match(check_name):
        raise LauncherError("Invalid check name.")
    return f"http://127.0.0.1:{int(web_port)}/browser-start?name={quote(check_name)}"


def build_arguments(profile_dir, proxy_port, start_url):
    """The complete, fixed list of options for Edge. Nothing here comes from the user."""
    profile = Path(profile_dir).resolve()
    normal = normal_edge_folder().resolve()
    if profile == normal or normal in profile.parents:
        raise LauncherError("Refusing to use the normal Edge profile.")
    if isinstance(proxy_port, bool) or not isinstance(proxy_port, int) \
            or not 1 <= proxy_port <= 65535:
        raise LauncherError("Invalid proxy port.")
    return [
        f"--user-data-dir={profile}",                 # DNSGuard's own profile folder
        f"--proxy-server=socks5://{PROXY_HOST}:{proxy_port}",   # website traffic -> our proxy
        # The proxy resolves every name, so this browser must not look anything up
        # itself. (The dashboard on 127.0.0.1 is reached directly, as before.)
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1",
        # Keep (almost) no saved pages on disk, so that a page you have visited before
        # cannot hide a new blacklist entry. (Open connections are ended by closing
        # the window; see the guides.)
        "--disk-cache-size=1",
        "--no-first-run",
        "--no-default-browser-check",
        start_url,
    ]


def _close_windows_of(pid):
    """Ask every window of ONE process to close (like pressing X). Windows only."""
    user32 = ctypes.windll.user32
    callback_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    user32.PostMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint,
                                    ctypes.c_size_t, ctypes.c_ssize_t]

    def callback(window, _):
        owner = ctypes.c_ulong()
        user32.GetWindowThreadProcessId(window, ctypes.byref(owner))
        if owner.value == pid:
            user32.PostMessageW(window, WM_CLOSE, 0, 0)
        return True

    user32.EnumWindows(callback_type(callback), 0)


class EdgeLauncher:
    def __init__(self, profile_dir, proxy_port, web_port, finder=find_edge,
                 popen=subprocess.Popen, close_windows=_close_windows_of):
        self.profile_dir = Path(profile_dir)
        self.proxy_port = proxy_port
        self.web_port = web_port
        self._find = finder
        self._popen = popen
        self._close_windows = close_windows
        self._process = None

    # ----- looking -------------------------------------------------------------
    def info(self):
        exe = self._find()
        return {"found": exe is not None, "version": edge_version(exe) if exe else None}

    @property
    def running(self):
        return self._process is not None and self._process.poll() is None

    # ----- doing -----------------------------------------------------------------
    def _start(self, check_name):
        exe = self._find()
        if exe is None:
            raise LauncherError("Microsoft Edge was not found on this computer.")
        arguments = build_arguments(self.profile_dir, self.proxy_port,
                                    start_page_url(self.web_port, check_name))
        self.profile_dir.mkdir(parents=True, exist_ok=True)
        try:        # a fixed program, a list of arguments, no shell
            return self._popen([str(exe), *arguments], shell=False, close_fds=True,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        except OSError as error:
            raise LauncherError(f"Edge could not be started: {error.strerror or error}")

    def launch(self, check_name):
        """Start the protected Edge (or, if it is already open, open a new tab in it)."""
        if self.running:
            self._start(check_name)      # Edge hands the new tab to the running window
            return
        process = self._start(check_name)
        try:
            code = process.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            self._process = process      # still running: that is what we want
            return
        raise LauncherError(
            f"Edge closed again straight away (exit code {code}). If a protected Edge "
            "window from an earlier DNSGuard session is still open, close it by hand and "
            "try again.")

    def open_check_tab(self, check_name):
        if not self.running:
            raise LauncherError("The protected browser is not open. Press Launch DNSGuard Edge.")
        self._start(check_name)

    def close(self):
        """Close ONLY the process that DNSGuard started. Returns True if one was open."""
        process, self._process = self._process, None
        if process is None or process.poll() is not None:
            return False
        try:
            self._close_windows(process.pid)    # the polite way: like pressing X
            process.wait(timeout=6)
        except subprocess.TimeoutExpired:
            process.terminate()                 # still there: end this one process only
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass
        return True

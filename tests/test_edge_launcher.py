"""Tests for the dedicated Edge launcher and for the "nothing changes Windows" rules.

No test here ever starts a real Edge: the launcher gets a pretend "Edge finder" and
a pretend process starter that only records what it was asked to do.
"""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from helpers import ROOT

from dnsguard import edge_launcher
from dnsguard.dns_server import new_check_name
from dnsguard.edge_launcher import (EdgeLauncher, LauncherError, build_arguments, edge_version,
                                    find_edge, start_page_url)

PROXY_PORT, WEB_PORT = 1080, 8080


class FakeProcess:
    """Pretends to be a running Edge."""
    next_pid = 4000

    def __init__(self, exits_with=None):
        FakeProcess.next_pid += 1
        self.pid = FakeProcess.next_pid
        self.exit_code = exits_with
        self.terminated = False
        self.stubborn = False            # ignores the polite "close" request

    def poll(self):
        return self.exit_code

    def wait(self, timeout=None):
        if self.exit_code is None:
            raise subprocess.TimeoutExpired("fake edge", timeout)
        return self.exit_code

    def terminate(self):
        self.terminated = True
        self.exit_code = 1


class LauncherCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.exe = self.folder / "Edge" / "Application" / "msedge.exe"
        self.starts = []                 # (command list, options) of every start
        self.closed = []                 # pids that were asked to close
        self.processes = []
        self.exit_codes = []             # script: how the next processes behave

        def popen(command, **options):
            self.starts.append((command, options))
            process = FakeProcess(self.exit_codes.pop(0) if self.exit_codes else None)
            self.processes.append(process)
            return process

        def close_windows(pid):
            self.closed.append(pid)
            for process in self.processes:
                if process.pid == pid and not process.stubborn:
                    process.exit_code = 0

        self.launcher = EdgeLauncher(self.folder / "profile", PROXY_PORT, WEB_PORT,
                                     finder=lambda: self.exe, popen=popen,
                                     close_windows=close_windows)


class SafeArguments(LauncherCase):
    def arguments(self):
        return build_arguments(self.folder / "profile", PROXY_PORT,
                               start_page_url(WEB_PORT, new_check_name()))

    def test_the_proxy_and_the_private_profile_are_set(self):
        arguments = self.arguments()
        self.assertIn(f"--user-data-dir={(self.folder / 'profile').resolve()}", arguments)
        self.assertIn("--proxy-server=socks5://127.0.0.1:1080", arguments)
        self.assertTrue(any(a.startswith("--host-resolver-rules=MAP * ~NOTFOUND") for a in arguments))
        self.assertIn("--disk-cache-size=1", arguments)       # saved pages cannot hide a block

    def test_only_known_options_and_one_dashboard_url(self):
        arguments = self.arguments()
        urls = [a for a in arguments if not a.startswith("--")]
        self.assertEqual(len(urls), 1)
        self.assertRegex(urls[0], r"^http://127\.0\.0\.1:8080/browser-start\?name=browser-[0-9a-f]{12}"
                                  r"\.verify\.dnsguard\.test$")
        for option in (a for a in arguments if a.startswith("--")):
            self.assertRegex(option.split("=")[0], r"^--(user-data-dir|proxy-server|"
                                                   r"host-resolver-rules|disk-cache-size|no-first-run|"
                                                   r"no-default-browser-check)$")

    def test_no_option_weakens_browser_security(self):
        text = " ".join(self.arguments()).lower()
        for unsafe in ("ignore-certificate-errors", "no-sandbox", "disable-web-security",
                       "allow-running-insecure", "disable-site-isolation", "unsafely-treat",
                       "disable-features", "proxy-bypass-list", "direct://", "no-proxy-server",
                       "remote-debugging", "disable-gpu-sandbox", "--incognito", "--kiosk"):
            self.assertNotIn(unsafe, text)

    def test_the_normal_edge_profile_is_refused(self):
        with tempfile.TemporaryDirectory() as local:
            normal = Path(local) / "Microsoft" / "Edge" / "User Data"
            normal.mkdir(parents=True)
            with mock.patch.dict(os.environ, {"LocalAppData": local}):
                for profile in (normal, normal / "Default", Path(local) / "Microsoft" / "Edge"):
                    with self.subTest(profile=profile):
                        with self.assertRaises(LauncherError):
                            build_arguments(profile, PROXY_PORT, "http://127.0.0.1:8080/x")
                # A different folder is fine:
                build_arguments(Path(local) / "DNSGuard" / "edge-profile", PROXY_PORT,
                                "http://127.0.0.1:8080/x")

    def test_bad_ports_are_refused(self):
        for port in (0, -1, 70000, "1080", None, True, 1080.5):
            with self.subTest(port=port):
                with self.assertRaises(LauncherError):
                    build_arguments(self.folder / "profile", port, "http://127.0.0.1:8080/x")

    def test_start_page_url_accepts_only_our_own_check_names(self):
        good = new_check_name()
        self.assertIn(good, start_page_url(WEB_PORT, good))
        for bad in ("example.com", good + "&x=1", "../" + good, good.upper(), "",
                    "browser-zzzzzzzzzzzz.verify.dnsguard.test", "javascript:alert(1)",
                    good + "\r\nHost: evil", "http://evil.example/" + good):
            with self.subTest(name=bad):
                with self.assertRaises(LauncherError):
                    start_page_url(WEB_PORT, bad)


class LaunchAndClose(LauncherCase):
    def test_launch_starts_the_found_exe_with_a_list_and_no_shell(self):
        self.launcher.launch(new_check_name())
        command, options = self.starts[0]
        self.assertIsInstance(command, list)
        self.assertEqual(command[0], str(self.exe))
        self.assertIs(options["shell"], False)
        self.assertTrue(self.launcher.running)
        self.assertTrue((self.folder / "profile").is_dir())      # DNSGuard's own folder

    def test_edge_not_found(self):
        launcher = EdgeLauncher(self.folder / "profile", PROXY_PORT, WEB_PORT,
                                finder=lambda: None, popen=lambda *a, **k: self.fail("started"))
        with self.assertRaises(LauncherError) as caught:
            launcher.launch(new_check_name())
        self.assertIn("not found", str(caught.exception))
        self.assertEqual(launcher.info(), {"found": False, "version": None})
        self.assertFalse(launcher.running)

    def test_edge_that_closes_straight_away_is_reported(self):
        self.exit_codes = [0]
        with self.assertRaises(LauncherError) as caught:
            self.launcher.launch(new_check_name())
        self.assertIn("closed again", str(caught.exception))
        self.assertFalse(self.launcher.running)

    def test_edge_that_cannot_be_started(self):
        def broken(command, **options):
            raise FileNotFoundError(2, "The system cannot find the file specified")

        launcher = EdgeLauncher(self.folder / "profile", PROXY_PORT, WEB_PORT,
                                finder=lambda: self.exe, popen=broken)
        with self.assertRaises(LauncherError):
            launcher.launch(new_check_name())

    def test_launching_again_opens_a_tab_and_keeps_tracking_the_first_process(self):
        self.launcher.launch(new_check_name())
        first = self.processes[0]
        self.launcher.launch(new_check_name())
        self.assertEqual(len(self.starts), 2)
        self.assertIs(self.launcher._process, first)

    def test_check_tab_needs_a_running_browser(self):
        with self.assertRaises(LauncherError):
            self.launcher.open_check_tab(new_check_name())
        self.assertEqual(self.starts, [])
        self.launcher.launch(new_check_name())
        self.launcher.open_check_tab(new_check_name())
        self.assertEqual(len(self.starts), 2)
        self.assertEqual(self.starts[1][0][1:-1], self.starts[0][0][1:-1])   # same options

    def test_close_closes_only_the_process_we_started(self):
        self.launcher.launch(new_check_name())
        other = FakeProcess()                    # an unrelated Edge window of the user
        pid = self.processes[0].pid
        self.assertTrue(self.launcher.close())
        self.assertEqual(self.closed, [pid])
        self.assertFalse(self.processes[0].terminated)
        self.assertIsNone(other.exit_code)       # the other one was not touched
        self.assertFalse(self.launcher.running)

    def test_a_process_that_ignores_the_close_request_is_ended_alone(self):
        self.launcher.launch(new_check_name())
        self.processes[0].stubborn = True
        with mock.patch.object(FakeProcess, "wait", side_effect=[
                subprocess.TimeoutExpired("fake", 6), 1]):
            self.assertTrue(self.launcher.close())
        self.assertTrue(self.processes[0].terminated)

    def test_close_when_nothing_is_open(self):
        self.assertFalse(self.launcher.close())
        self.assertEqual(self.closed, [])

    def test_the_launcher_has_no_way_to_run_other_commands(self):
        # The only public actions take a check name, never a command or a path.
        public = [name for name in dir(self.launcher) if not name.startswith("_")]
        self.assertEqual(sorted(public), ["close", "info", "launch", "open_check_tab",
                                          "profile_dir", "proxy_port", "running", "web_port"])


class FindingEdge(unittest.TestCase):
    def test_finds_edge_only_in_the_normal_install_folders(self):
        with tempfile.TemporaryDirectory() as root:
            exe = Path(root) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"")
            with mock.patch.dict(os.environ, {"ProgramFiles(x86)": root, "ProgramFiles": "",
                                              "LocalAppData": ""}):
                self.assertEqual(find_edge(), exe)
            with mock.patch.dict(os.environ, {"ProgramFiles(x86)": "", "ProgramFiles": "",
                                              "LocalAppData": ""}):
                self.assertIsNone(find_edge())

    def test_version_is_the_highest_numbered_folder(self):
        with tempfile.TemporaryDirectory() as root:
            exe = Path(root) / "msedge.exe"
            for name in ("99.9.9.9", "100.0.0.1", "SetupMetrics", "100.0.0"):
                (Path(root) / name).mkdir()
            self.assertEqual(edge_version(exe), "100.0.0.1")
        self.assertIsNone(edge_version(Path("/does/not/exist/msedge.exe")))


class NothingChangesWindows(unittest.TestCase):
    """Scans DNSGuard's own source files for anything that could change Windows."""

    SOURCES = [p for p in ROOT.rglob("*") if p.is_file()
               and p.suffix in (".py", ".bat", ".js", ".html", ".ps1")
               and not {".venv", "tests", "__pycache__", "data"} & set(p.relative_to(ROOT).parts)]
    FORBIDDEN = ("RunAs", "ExecutionPolicy", "winreg", "reg add", "reg delete", "netsh",
                 "Set-DnsClient", "Set-NetIPInterface", "schtasks", "Register-ScheduledTask",
                 "Set-MpPreference", "Add-MpPreference", "New-NetFirewallRule",
                 "Invoke-WebRequest", "Invoke-Expression", "EncodedCommand", "taskkill",
                 "Stop-Process", "flushdns", "sc config", "sc create", "ProxyEnable",
                 "Internet Settings", "shell=True", "os.system", "os.popen", "--no-sandbox",
                 "ignore-certificate-errors", "disable-web-security", "IsUserAnAdmin",
                 "ShellExecute", "AutoConfigURL", "PolicyDefaults")

    def test_the_source_files_were_found(self):
        names = {p.name for p in self.SOURCES}
        self.assertTrue({"app.py", "browser_proxy.py", "edge_launcher.py"} <= names)

    def test_no_forbidden_words_anywhere(self):
        for path in self.SOURCES:
            text = path.read_text(encoding="utf-8", errors="replace")
            for word in self.FORBIDDEN:
                with self.subTest(file=path.name, word=word):
                    self.assertNotIn(word.lower(), text.lower())

    def test_only_the_three_plain_launchers_and_no_powershell_scripts(self):
        self.assertEqual(sorted(p.name for p in ROOT.glob("*.bat")),
                         ["Create Desktop Shortcut.bat", "Setup.bat", "Start DNSGuard.bat"])
        self.assertEqual(list(ROOT.rglob("*.ps1")) and [p for p in ROOT.rglob("*.ps1")
                         if ".venv" not in p.parts], [])
        self.assertFalse((ROOT / "protection").exists())
        self.assertFalse((ROOT / "dnsguard" / "protection.py").exists())

    def test_only_two_modules_start_programs_and_only_the_expected_ones(self):
        users = sorted(p.name for p in (ROOT / "dnsguard").glob("*.py")
                       if "subprocess" in p.read_text(encoding="utf-8"))
        self.assertEqual(users, ["edge_launcher.py", "legacy_check.py"])
        self.assertIn('[program, "/all"]', (ROOT / "dnsguard" / "legacy_check.py").read_text())
        launcher = (ROOT / "dnsguard" / "edge_launcher.py").read_text()
        self.assertEqual(len(re.findall(r"self\._popen\(", launcher)), 1)    # one place only
        self.assertIn("[str(exe), *arguments]", launcher)

    def test_no_dependency_besides_flask_and_dnslib(self):
        names = {re.split(r"[<>=~! ]", line)[0].lower() for line in
                 (ROOT / "requirements.txt").read_text().splitlines() if line.strip()}
        self.assertEqual(names, {"dnslib", "flask"})


if __name__ == "__main__":
    unittest.main()

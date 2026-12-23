# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in macOS LaunchAgent registration, proven on a fake HOME.

Every test runs on Linux and on macOS: the platform is injected, ``launchctl``
is replaced by a recording stand-in, and nothing outside a temporary
directory is read or written.  No test installs, loads, or removes anything
on the host.
"""

from __future__ import annotations

import os
import plistlib
import stat
import subprocess
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest import mock

from termrecall import launchd
from termrecall.cli import run
from termrecall.doctor import _launchd_diagnostic

SRC = Path(__file__).resolve().parents[1] / "src"


def _private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


class _ForeignStat:
    """An ``os.stat_result`` stand-in that reports another owner."""

    def __init__(self, metadata: os.stat_result, uid: int) -> None:
        self._metadata = metadata
        self.st_uid = uid

    def __getattr__(self, name: str):
        return getattr(self._metadata, name)


class LaunchdRegistrationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="tr-launchd-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.home = _private_dir(self.root / "home")
        _private_dir(self.home / "Library")
        self.executable = self.root / "bin" / "termrecall"
        _private_dir(self.executable.parent)
        self.executable.write_text("#!/bin/sh\nexit 0\n")
        self.executable.chmod(0o755)
        self.other_executable = self.root / "bin" / "termrecall-next"
        self.other_executable.write_text("#!/bin/sh\nexit 0\n")
        self.other_executable.chmod(0o755)
        self.calls: list[tuple[str, ...]] = []

        def runner(argv):
            self.calls.append(tuple(argv))
            return 0, ""

        self.runner = runner
        self.path = launchd.plist_path(self.home)

    # -- rendering ---------------------------------------------------------

    def test_render_matches_the_public_cli_renderer(self):
        stdout, stderr = StringIO(), StringIO()
        code = run(["launchd-plist", "--executable", str(self.executable)], StringIO(), stdout, stderr)
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertEqual(launchd.render_plist(str(self.executable)), stdout.getvalue())

    def test_render_escapes_xml_and_can_disable(self):
        rendered = launchd.render_plist("/Applications/R&D <test>/termrecall", disabled=True)
        self.assertIn("<string>/Applications/R&amp;D &lt;test&gt;/termrecall</string>", rendered)
        self.assertNotIn("__TERMRECALL_BIN__", rendered)
        self.assertTrue(plistlib.loads(rendered.encode("utf-8"))["Disabled"])

    # -- install -----------------------------------------------------------

    def test_install_writes_a_private_owned_plist_and_loads_it(self):
        result = launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        self.assertTrue(result.changed)
        self.assertTrue(self.path.is_file())
        metadata = self.path.lstat()
        self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o600)
        self.assertEqual(metadata.st_uid, os.getuid())
        self.assertEqual(metadata.st_nlink, 1)
        data = plistlib.loads(self.path.read_bytes())
        self.assertEqual(data["Label"], launchd.LABEL)
        self.assertEqual(data["ProgramArguments"], [str(self.executable), "agents", "--collect"])
        self.assertNotIn("Disabled", data)
        self.assertEqual(self.calls, [("bootstrap", f"gui/{os.getuid()}", str(self.path))])

    def test_install_is_idempotent(self):
        first = launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        before = self.path.read_bytes()
        second = launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        self.assertTrue(first.changed)
        self.assertFalse(second.changed)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(stat.S_IMODE(self.path.lstat().st_mode), 0o600)
        self.assertEqual(len(self.calls), 2)

    def test_install_updates_a_plist_it_owns(self):
        launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        result = launchd.install(self.home, str(self.other_executable), platform="darwin", runner=self.runner)
        self.assertTrue(result.changed)
        data = plistlib.loads(self.path.read_bytes())
        self.assertEqual(data["ProgramArguments"][0], str(self.other_executable))

    def test_install_refuses_an_unrelated_file(self):
        _private_dir(self.path.parent)
        self.path.write_bytes(b"not a plist at all\n")
        self.path.chmod(0o600)
        with self.assertRaisesRegex(launchd.LaunchdError, "unrelated file"):
            launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        self.assertEqual(self.path.read_bytes(), b"not a plist at all\n")

    def test_install_refuses_a_foreign_plist_with_our_label(self):
        _private_dir(self.path.parent)
        payload = plistlib.dumps({
            "Label": launchd.LABEL,
            "ProgramArguments": ["/bin/true", "something", "else"],
        })
        self.path.write_bytes(payload)
        self.path.chmod(0o600)
        with self.assertRaisesRegex(launchd.LaunchdError, "unrelated file"):
            launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        self.assertEqual(self.path.read_bytes(), payload)

    def test_install_refuses_wrong_permissions(self):
        _private_dir(self.path.parent)
        payload = launchd.render_plist(str(self.executable)).encode("utf-8")
        self.path.write_bytes(payload)
        self.path.chmod(0o644)
        with self.assertRaisesRegex(launchd.LaunchdError, "expected mode 0600"):
            launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        self.assertEqual(self.path.read_bytes(), payload)
        self.assertEqual(stat.S_IMODE(self.path.lstat().st_mode), 0o644)

    def test_install_refuses_a_wrong_owner(self):
        _private_dir(self.path.parent)
        payload = launchd.render_plist(str(self.executable)).encode("utf-8")
        self.path.write_bytes(payload)
        self.path.chmod(0o600)
        real_lstat = os.lstat

        def fake_lstat(path):
            metadata = real_lstat(path)
            if Path(path) == self.path:
                return _ForeignStat(metadata, os.getuid() + 1)
            return metadata

        with mock.patch("termrecall.launchd._lstat", fake_lstat):
            with self.assertRaisesRegex(launchd.LaunchdError, "not owned by the current user"):
                launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
            self.assertEqual(launchd.status(self.home).state, "unsafe")
        self.assertEqual(self.path.read_bytes(), payload)

    def test_install_refuses_a_symlink(self):
        _private_dir(self.path.parent)
        decoy = self.root / "decoy.plist"
        decoy.write_text(launchd.render_plist(str(self.executable)))
        self.path.symlink_to(decoy)
        with self.assertRaisesRegex(launchd.LaunchdError, "symlink"):
            launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        self.assertTrue(self.path.is_symlink())
        self.assertEqual(decoy.read_text(), launchd.render_plist(str(self.executable)))

    def test_install_requires_an_absolute_existing_executable(self):
        cases = {
            "relative/termrecall": "absolute path",
            "": "absolute path",
            str(self.root / "missing"): "not available",
            str(self.home): "not a regular file",
        }
        for value, expected in cases.items():
            with self.subTest(executable=value):
                with self.assertRaisesRegex(launchd.LaunchdError, expected):
                    launchd.install(self.home, value, platform="darwin", runner=self.runner)
        plain = self.root / "bin" / "plain"
        plain.write_text("#!/bin/sh\n")
        plain.chmod(0o644)
        with self.assertRaisesRegex(launchd.LaunchdError, "not executable"):
            launchd.install(self.home, str(plain), platform="darwin", runner=self.runner)
        plain.chmod(0o777)
        with self.assertRaisesRegex(launchd.LaunchdError, "group- or world-writable"):
            launchd.install(self.home, str(plain), platform="darwin", runner=self.runner)
        with self.assertRaisesRegex(launchd.LaunchdError, "control characters"):
            launchd.install(self.home, "/tmp/term\nrecall", platform="darwin", runner=self.runner)
        self.assertFalse(self.path.exists())

    def test_install_refuses_off_darwin(self):
        with self.assertRaisesRegex(launchd.LaunchdError, "only supported on macOS"):
            launchd.install(self.home, str(self.executable), platform="linux", runner=self.runner)
        self.assertFalse((self.home / "Library" / "LaunchAgents").exists())

    def test_install_refuses_a_group_writable_agents_directory(self):
        directory = self.home / "Library" / "LaunchAgents"
        directory.mkdir()
        directory.chmod(0o770)
        with self.assertRaisesRegex(launchd.LaunchdError, "group- or world-writable"):
            launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        self.assertFalse(self.path.exists())

    def test_install_refuses_a_symlinked_agents_directory(self):
        elsewhere = _private_dir(self.root / "elsewhere")
        (self.home / "Library" / "LaunchAgents").symlink_to(elsewhere, target_is_directory=True)
        with self.assertRaises(launchd.LaunchdError):
            launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        self.assertFalse(self.path.exists())
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_install_dry_run_changes_nothing(self):
        result = launchd.install(
            self.home, str(self.executable), platform="darwin", runner=self.runner, dry_run=True
        )
        self.assertFalse(result.changed)
        self.assertFalse((self.home / "Library" / "LaunchAgents").exists())
        self.assertEqual(self.calls, [])

    def test_install_can_skip_loading(self):
        launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner, load=False)
        self.assertEqual(self.calls, [])

    # -- disable and remove ------------------------------------------------

    def test_disable_keeps_the_registration_and_stops_the_agent(self):
        launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        result = launchd.disable(self.home, platform="darwin", runner=self.runner)
        self.assertTrue(result.changed)
        self.assertTrue(self.path.is_file())
        self.assertTrue(plistlib.loads(self.path.read_bytes())["Disabled"])
        self.assertEqual(stat.S_IMODE(self.path.lstat().st_mode), 0o600)
        self.assertEqual(launchd.status(self.home).state, "disabled")
        self.assertIn(("bootout", f"gui/{os.getuid()}/{launchd.LABEL}"), self.calls)

    def test_disable_is_idempotent_and_safe_when_absent(self):
        empty = launchd.disable(self.home, platform="darwin", runner=self.runner)
        self.assertFalse(empty.changed)
        launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        launchd.disable(self.home, platform="darwin", runner=self.runner)
        again = launchd.disable(self.home, platform="darwin", runner=self.runner)
        self.assertFalse(again.changed)
        self.assertTrue(plistlib.loads(self.path.read_bytes())["Disabled"])

    def test_remove_deletes_only_the_registered_plist(self):
        launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        sibling = self.path.parent / "com.example.other.plist"
        sibling.write_text("<plist/>\n")
        sibling.chmod(0o600)
        result = launchd.remove(self.home, platform="darwin", runner=self.runner)
        self.assertTrue(result.changed)
        self.assertFalse(self.path.exists())
        self.assertTrue(sibling.is_file())
        self.assertTrue(self.path.parent.is_dir())

    def test_remove_keeps_a_pre_existing_empty_directory(self):
        # TermRecall must only ever delete what it created: a directory that
        # already existed (even an empty one) survives removal.
        agents = self.home / "Library" / "LaunchAgents"
        _private_dir(agents)
        launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        result = launchd.remove(self.home, platform="darwin", runner=self.runner)
        self.assertTrue(result.changed)
        self.assertFalse(self.path.exists())
        self.assertTrue(agents.is_dir())
        self.assertEqual(list(agents.iterdir()), [])
        self.assertNotIn("directory", " ".join(result.messages).lower())

    def test_remove_keeps_the_directory_it_created(self):
        launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        launchd.remove(self.home, platform="darwin", runner=self.runner)
        self.assertTrue((self.home / "Library" / "LaunchAgents").is_dir())

    def test_pruning_the_agents_directory_is_refused(self):
        with self.assertRaises(launchd.LaunchdError):
            launchd._prune_empty_agents_dir(self.home, 1000)

    def test_remove_refuses_an_unrelated_file(self):
        _private_dir(self.path.parent)
        self.path.write_bytes(b"someone else's agent\n")
        self.path.chmod(0o600)
        with self.assertRaisesRegex(launchd.LaunchdError, "unrelated file"):
            launchd.remove(self.home, platform="darwin", runner=self.runner)
        self.assertEqual(self.path.read_bytes(), b"someone else's agent\n")

    def test_remove_refuses_a_symlink(self):
        _private_dir(self.path.parent)
        decoy = self.root / "decoy.plist"
        decoy.write_text(launchd.render_plist(str(self.executable)))
        self.path.symlink_to(decoy)
        with self.assertRaisesRegex(launchd.LaunchdError, "symlink"):
            launchd.remove(self.home, platform="darwin", runner=self.runner)
        self.assertTrue(self.path.is_symlink())

    def test_remove_is_idempotent_when_absent(self):
        result = launchd.remove(self.home, platform="darwin", runner=self.runner)
        self.assertFalse(result.changed)
        self.assertEqual(self.calls, [])

    # -- status and doctor -------------------------------------------------

    def test_status_reports_every_state(self):
        self.assertEqual(launchd.status(self.home).state, "absent")
        launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        installed = launchd.status(self.home)
        self.assertEqual(installed.state, "installed")
        self.assertEqual(installed.executable, str(self.executable))
        self.assertTrue(installed.registered)
        launchd.disable(self.home, platform="darwin", runner=self.runner)
        self.assertEqual(launchd.status(self.home).state, "disabled")
        self.path.write_bytes(b"foreign\n")
        self.path.chmod(0o600)
        self.assertEqual(launchd.status(self.home).state, "foreign")
        self.path.chmod(0o666)
        self.assertEqual(launchd.status(self.home).state, "unsafe")

    def test_doctor_reports_the_registration(self):
        absent = _launchd_diagnostic(self.home, os.getuid(), platform="darwin")
        self.assertEqual((absent.name, absent.status), ("launchd agent", "ok"))
        self.assertIn("no LaunchAgent is registered", absent.message)

        launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        installed = _launchd_diagnostic(self.home, os.getuid(), platform="darwin")
        self.assertEqual(installed.status, "ok")
        self.assertIn(str(self.path), installed.message)

        launchd.disable(self.home, platform="darwin", runner=self.runner)
        self.assertIn("disabled", _launchd_diagnostic(self.home, os.getuid(), platform="darwin").message)

        self.path.write_bytes(b"foreign\n")
        self.path.chmod(0o600)
        self.assertEqual(_launchd_diagnostic(self.home, os.getuid(), platform="darwin").status, "warning")
        self.path.chmod(0o666)
        self.assertEqual(_launchd_diagnostic(self.home, os.getuid(), platform="darwin").status, "error")

    def test_doctor_reports_a_missing_registered_executable(self):
        launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        self.executable.rename(self.root / "bin" / "termrecall-moved")
        diagnostic = _launchd_diagnostic(self.home, os.getuid(), platform="darwin")
        self.assertEqual(diagnostic.status, "warning")
        self.assertIn("registered executable is missing", diagnostic.message)

    def test_doctor_is_not_applicable_off_darwin(self):
        diagnostic = _launchd_diagnostic(self.home, os.getuid(), platform="linux")
        self.assertEqual(diagnostic.status, "ok")
        self.assertIn("not applicable", diagnostic.message)

    # -- command line ------------------------------------------------------

    def _cli(self, argv, *, darwin: bool = True):
        stdout, stderr = StringIO(), StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(self.home)}), mock.patch(
            "termrecall.launchd._platform", return_value="darwin" if darwin else "linux"
        ), mock.patch("termrecall.launchd._launchctl", lambda argv: (self.calls.append(tuple(argv)) or (0, ""))):
            code = run(argv, StringIO(), stdout, stderr)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_setup_launchd_enable_is_explicit_and_needs_no_manifest(self):
        code, out, err = self._cli(["setup", "--launchd", "enable", "--executable", str(self.executable)])
        self.assertEqual(code, 0, err)
        self.assertIn("Registered the TermRecall LaunchAgent", out)
        self.assertTrue(self.path.is_file())
        self.assertEqual(self.calls, [("bootstrap", f"gui/{os.getuid()}", str(self.path))])

    def test_setup_without_flags_never_registers(self):
        code, out, err = self._cli(["setup"])
        self.assertNotEqual(code, 0)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.calls, [])

    def test_setup_launchd_dry_run_writes_nothing(self):
        code, out, err = self._cli(["setup", "--launchd", "enable", "--dry-run", "--executable", str(self.executable)])
        self.assertEqual(code, 0, err)
        self.assertIn("would", out)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.calls, [])

    def test_setup_launchd_enable_refuses_off_darwin(self):
        code, out, err = self._cli(["setup", "--launchd", "enable"], darwin=False)
        self.assertEqual(code, 2)
        self.assertIn("only supported on macOS", err)
        self.assertFalse(self.path.exists())

    def test_launchd_command_status_disable_and_remove(self):
        code, out, _ = self._cli(["launchd", "status"])
        self.assertEqual(code, 0)
        self.assertIn("absent", out)

        code, out, err = self._cli(["launchd", "enable", "--executable", str(self.executable), "--no-load"])
        self.assertEqual(code, 0, err)
        self.assertTrue(self.path.is_file())
        self.assertEqual(self.calls, [])

        code, out, _ = self._cli(["launchd", "disable"])
        self.assertEqual(code, 0)
        self.assertIn("Disabled", out)
        self.assertTrue(plistlib.loads(self.path.read_bytes())["Disabled"])

        code, out, _ = self._cli(["launchd", "remove"])
        self.assertEqual(code, 0)
        self.assertIn("Removed", out)
        self.assertFalse(self.path.exists())

    def test_launchd_command_reports_a_foreign_file(self):
        _private_dir(self.path.parent)
        self.path.write_bytes(b"foreign\n")
        self.path.chmod(0o600)
        code, out, err = self._cli(["launchd", "enable", "--executable", str(self.executable)])
        self.assertEqual(code, 2)
        self.assertIn("unrelated file", err)
        self.assertEqual(self.path.read_bytes(), b"foreign\n")

    def test_uninstall_removes_the_registration_and_nothing_else(self):
        launchd.install(self.home, str(self.executable), platform="darwin", runner=self.runner)
        sibling = self.path.parent / "com.example.other.plist"
        sibling.write_text("<plist/>\n")
        sibling.chmod(0o600)
        env = dict(os.environ, HOME=str(self.home), PYTHONPATH=str(SRC))
        env.pop("XDG_RUNTIME_DIR", None)
        result = subprocess.run(
            [sys.executable, "-m", "termrecall", "uninstall", "--yes"],
            env=env, capture_output=True, text=True, timeout=120,
        )
        self.assertIn("Removed the TermRecall LaunchAgent", result.stdout)
        self.assertFalse(self.path.exists())
        self.assertTrue(sibling.is_file())
        self.assertEqual(sibling.read_text(), "<plist/>\n")

    def test_doctor_cli_reports_and_never_registers(self):
        env = dict(os.environ, HOME=str(self.home), PYTHONPATH=str(SRC))
        env.pop("XDG_RUNTIME_DIR", None)
        result = subprocess.run(
            [sys.executable, "-m", "termrecall", "doctor"],
            env=env, capture_output=True, text=True, timeout=120,
        )
        self.assertIn("launchd agent:", result.stdout)
        self.assertFalse((self.home / "Library" / "LaunchAgents").exists())


if __name__ == "__main__":
    unittest.main()

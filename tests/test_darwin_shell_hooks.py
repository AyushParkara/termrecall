# SPDX-License-Identifier: GPL-3.0-or-later
"""Manifest-free Zsh and Bash capture-hook setup, proven on a fake HOME.

The tests run on Linux and on macOS: the shell start-up file and the hook
copy always live under a temporary HOME, and the platform is injected where a
Darwin-specific branch is exercised.  Nothing outside the temporary directory
is read or written.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest import mock

from termrecall import shell_hooks
from termrecall.cli import run

SRC = Path(__file__).resolve().parents[1] / "src"


def _private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


class ShellHookTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="tr-shellhook-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.home = _private_dir(self.root / "home")
        self.config_root = self.home / ".config" / "termrecall"
        self.env = {"HOME": str(self.home), "XDG_CONFIG_HOME": str(self.home / ".config")}
        self.zsh_hook = self.config_root / "zsh-integration.zsh"
        self.bash_hook = self.config_root / "bash-integration.bash"
        self.zshrc = self.home / ".zshrc"
        self.bashrc = self.home / ".bashrc"

    # -- zsh ---------------------------------------------------------------

    def test_zsh_enable_installs_the_packaged_hook_and_a_marked_block(self):
        result = shell_hooks.enable("zsh", self.home, self.env)
        self.assertTrue(result.changed)
        self.assertEqual(result.rc_path, self.zshrc)
        self.assertEqual(result.hook_path, self.zsh_hook)
        self.assertEqual(self.zsh_hook.read_bytes(), shell_hooks.SHELLS["zsh"].packaged.read_bytes())
        self.assertEqual(stat.S_IMODE(self.zsh_hook.lstat().st_mode), 0o600)
        self.assertEqual(self.zsh_hook.lstat().st_uid, os.getuid())
        text = self.zshrc.read_text()
        self.assertIn("# >>> termrecall zsh hook >>>", text)
        self.assertIn(f"[ -f '{self.zsh_hook}' ] && . '{self.zsh_hook}'", text)
        self.assertIn("# <<< termrecall zsh hook <<<", text)
        self.assertEqual(stat.S_IMODE(self.zshrc.lstat().st_mode), 0o600)
        self.assertEqual(shell_hooks.status("zsh", self.home, self.env).state, "installed")

    def test_zsh_enable_is_idempotent(self):
        shell_hooks.enable("zsh", self.home, self.env)
        before = (self.zshrc.read_bytes(), self.zsh_hook.read_bytes())
        again = shell_hooks.enable("zsh", self.home, self.env)
        self.assertFalse(again.changed)
        self.assertEqual((self.zshrc.read_bytes(), self.zsh_hook.read_bytes()), before)

    def test_zsh_honours_zdotdir(self):
        zdotdir = _private_dir(self.root / "zdot")
        env = dict(self.env, ZDOTDIR=str(zdotdir))
        result = shell_hooks.enable("zsh", self.home, env)
        self.assertEqual(result.rc_path, zdotdir / ".zshrc")
        self.assertTrue((zdotdir / ".zshrc").is_file())
        self.assertFalse(self.zshrc.exists())

    def test_zsh_preserves_existing_rc_content_and_mode(self):
        self.zshrc.write_text("export FOO=1\n")
        self.zshrc.chmod(0o640)
        shell_hooks.enable("zsh", self.home, self.env)
        self.assertTrue(self.zshrc.read_text().startswith("export FOO=1\n"))
        self.assertEqual(stat.S_IMODE(self.zshrc.lstat().st_mode), 0o640)
        shell_hooks.disable("zsh", self.home, self.env)
        self.assertEqual(self.zshrc.read_text(), "export FOO=1\n")
        self.assertEqual(stat.S_IMODE(self.zshrc.lstat().st_mode), 0o640)

    def test_zsh_refuses_a_symlinked_rc_file(self):
        real = self.root / "real-zshrc"
        real.write_text("# real\n")
        self.zshrc.symlink_to(real)
        with self.assertRaisesRegex(shell_hooks.ShellHookError, "symlink"):
            shell_hooks.enable("zsh", self.home, self.env)
        self.assertEqual(real.read_text(), "# real\n")
        self.assertTrue(self.zshrc.is_symlink())

    def test_zsh_refuses_malformed_or_duplicated_markers(self):
        spec = shell_hooks.SHELLS["zsh"]
        for raw in (
            spec.begin + b"\n" + spec.begin + b"\n",
            spec.begin + b"\nsource /tmp/other\n",
            spec.begin,
        ):
            with self.subTest(raw=raw):
                self.zshrc.write_bytes(raw)
                self.zshrc.chmod(0o600)
                with self.assertRaisesRegex(shell_hooks.ShellHookError, "malformed or duplicated"):
                    shell_hooks.enable("zsh", self.home, self.env)
                self.assertEqual(self.zshrc.read_bytes(), raw)

    def test_zsh_refuses_an_unrelated_hook_file(self):
        _private_dir(self.config_root)
        self.zsh_hook.write_bytes(b"#!/bin/sh\n# not ours\n")
        self.zsh_hook.chmod(0o600)
        with self.assertRaisesRegex(shell_hooks.ShellHookError, "unrelated file"):
            shell_hooks.enable("zsh", self.home, self.env)
        self.assertEqual(self.zsh_hook.read_bytes(), b"#!/bin/sh\n# not ours\n")
        self.assertFalse(self.zshrc.exists())

    def test_zsh_refuses_a_group_writable_hook_directory(self):
        self.config_root.mkdir(parents=True)
        self.config_root.chmod(0o770)
        with self.assertRaisesRegex(shell_hooks.ShellHookError, "group- or world-writable"):
            shell_hooks.enable("zsh", self.home, self.env)
        self.assertFalse(self.zsh_hook.exists())
        self.assertFalse(self.zshrc.exists())

    def test_zsh_refuses_an_installer_managed_rc_block(self):
        self.zshrc.write_text("# >>> termrecall v1 >>>\nsource /opt/termrecall\n# <<< termrecall v1 <<<\n")
        self.zshrc.chmod(0o600)
        with self.assertRaisesRegex(shell_hooks.ShellHookError, "installer-managed"):
            shell_hooks.enable("zsh", self.home, self.env)

    def test_zsh_disable_removes_exactly_what_it_installed(self):
        self.zshrc.write_text("alias ll='ls -l'\n")
        self.zshrc.chmod(0o600)
        shell_hooks.enable("zsh", self.home, self.env)
        result = shell_hooks.disable("zsh", self.home, self.env)
        self.assertTrue(result.changed)
        self.assertEqual(self.zshrc.read_text(), "alias ll='ls -l'\n")
        self.assertFalse(self.zsh_hook.exists())
        self.assertEqual(shell_hooks.status("zsh", self.home, self.env).state, "absent")

    def test_zsh_disable_is_idempotent_when_absent(self):
        result = shell_hooks.disable("zsh", self.home, self.env)
        self.assertFalse(result.changed)
        self.assertFalse(self.zshrc.exists())

    def test_zsh_disable_leaves_a_modified_hook_file_alone(self):
        shell_hooks.enable("zsh", self.home, self.env)
        self.zsh_hook.write_bytes(b"# edited by the user\n")
        result = shell_hooks.disable("zsh", self.home, self.env)
        self.assertTrue(result.changed)
        self.assertTrue(self.zsh_hook.exists())
        self.assertEqual(self.zsh_hook.read_bytes(), b"# edited by the user\n")
        self.assertTrue(any("left" in warning for warning in result.warnings))
        self.assertEqual(self.zshrc.read_text(), "")

    def test_zsh_dry_run_changes_nothing(self):
        result = shell_hooks.enable("zsh", self.home, self.env, dry_run=True)
        self.assertFalse(result.changed)
        self.assertFalse(self.zsh_hook.exists())
        self.assertFalse(self.zshrc.exists())

    # -- bash --------------------------------------------------------------

    def test_bash_enable_and_disable_use_bashrc_off_darwin(self):
        with mock.patch("termrecall.shell_hooks._platform", return_value="linux"):
            result = shell_hooks.enable("bash", self.home, self.env)
            self.assertEqual(result.rc_path, self.bashrc)
            self.assertEqual(self.bash_hook.read_bytes(), shell_hooks.SHELLS["bash"].packaged.read_bytes())
            self.assertIn("# >>> termrecall bash hook >>>", self.bashrc.read_text())
            self.assertNotIn("termrecall v1", self.bashrc.read_text())
            shell_hooks.disable("bash", self.home, self.env)
        self.assertEqual(self.bashrc.read_text(), "")
        self.assertFalse(self.bash_hook.exists())

    def test_bash_on_darwin_uses_an_existing_login_profile(self):
        profile = self.home / ".bash_profile"
        profile.write_text("# login profile\n")
        profile.chmod(0o600)
        with mock.patch("termrecall.shell_hooks._platform", return_value="darwin"):
            result = shell_hooks.enable("bash", self.home, self.env)
        self.assertEqual(result.rc_path, profile)
        self.assertIn("termrecall bash hook", profile.read_text())
        self.assertFalse(self.bashrc.exists())

    def test_bash_on_darwin_falls_back_to_bash_login(self):
        login = self.home / ".bash_login"
        login.write_text("# login\n")
        login.chmod(0o600)
        with mock.patch("termrecall.shell_hooks._platform", return_value="darwin"):
            result = shell_hooks.enable("bash", self.home, self.env)
        self.assertEqual(result.rc_path, login)

    def test_bash_on_darwin_refuses_without_a_login_profile(self):
        with mock.patch("termrecall.shell_hooks._platform", return_value="darwin"):
            with self.assertRaisesRegex(shell_hooks.ShellHookError, "no Bash login profile"):
                shell_hooks.enable("bash", self.home, self.env)
            state = shell_hooks.status("bash", self.home, self.env)
        self.assertEqual(state.state, "absent")
        self.assertFalse(self.bashrc.exists())
        self.assertFalse(self.bash_hook.exists())

    def test_bash_refuses_when_an_installer_manifest_owns_the_integration(self):
        _private_dir(self.config_root)
        (self.config_root / "install-manifest.json").write_text("{}\n")
        with mock.patch("termrecall.shell_hooks._platform", return_value="linux"):
            with self.assertRaisesRegex(shell_hooks.ShellHookError, "manifest owns the Bash integration"):
                shell_hooks.enable("bash", self.home, self.env)
        self.assertFalse(self.bashrc.exists())
        self.assertFalse(self.bash_hook.exists())

    def test_bash_refuses_an_installer_managed_rc_block(self):
        self.bashrc.write_text("# >>> termrecall v1 >>>\nsource /opt/termrecall\n# <<< termrecall v1 <<<\n")
        self.bashrc.chmod(0o600)
        with mock.patch("termrecall.shell_hooks._platform", return_value="linux"):
            with self.assertRaisesRegex(shell_hooks.ShellHookError, "installer-managed"):
                shell_hooks.enable("bash", self.home, self.env)

    def test_explicit_rc_path_is_honoured(self):
        target = self.root / "custom-rc"
        target.write_text("# custom\n")
        target.chmod(0o600)
        result = shell_hooks.enable("zsh", self.home, self.env, rc=target)
        self.assertEqual(result.rc_path, target)
        self.assertIn("termrecall zsh hook", target.read_text())
        with self.assertRaisesRegex(shell_hooks.ShellHookError, "canonical absolute path"):
            shell_hooks.enable("zsh", self.home, self.env, rc="relative/rc")

    # -- status ------------------------------------------------------------

    def test_status_reports_foreign_and_unsafe_states(self):
        self.assertEqual(shell_hooks.status("zsh", self.home, self.env).state, "absent")
        shell_hooks.enable("zsh", self.home, self.env)
        self.assertEqual(shell_hooks.status("zsh", self.home, self.env).state, "installed")
        self.zsh_hook.write_bytes(b"# not the packaged hook\n")
        self.assertEqual(shell_hooks.status("zsh", self.home, self.env).state, "foreign")
        self.zshrc.write_bytes(b"# no block here\n")
        self.assertEqual(shell_hooks.status("zsh", self.home, self.env).state, "foreign")

    def test_status_reports_an_orphan_block_as_installed(self):
        shell_hooks.enable("zsh", self.home, self.env)
        self.zsh_hook.rename(self.root / "moved-hook")
        state = shell_hooks.status("zsh", self.home, self.env)
        self.assertEqual(state.state, "installed")
        self.assertIn("hook file is missing", state.detail)

    def test_status_reports_a_symlinked_hook_file_as_unsafe(self):
        shell_hooks.enable("zsh", self.home, self.env)
        target = self.root / "elsewhere-hook"
        target.write_bytes(self.zsh_hook.read_bytes())
        self.zsh_hook.rename(self.root / "saved-hook")
        self.zsh_hook.symlink_to(target)
        self.assertEqual(shell_hooks.status("zsh", self.home, self.env).state, "unsafe")

    # -- command line ------------------------------------------------------

    def _cli(self, argv):
        stdout, stderr = StringIO(), StringIO()
        with mock.patch.dict(os.environ, self.env):
            code = run(argv, StringIO(), stdout, stderr)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_setup_zsh_and_bash_hook_through_the_cli(self):
        # A login profile exists so the Bash target resolves on macOS too.
        (self.home / ".bash_profile").write_text("# login profile\n")
        (self.home / ".bash_profile").chmod(0o600)
        code, out, err = self._cli(["setup", "--zsh", "enable"])
        self.assertEqual(code, 0, err)
        self.assertIn("Installed the zsh hook", out)
        self.assertTrue(self.zsh_hook.is_file())

        code, out, err = self._cli(["setup", "--bash-hook", "enable"])
        self.assertEqual(code, 0, err)
        self.assertIn("Installed the bash hook", out)
        self.assertTrue(self.bash_hook.is_file())

        code, out, err = self._cli(["setup", "--zsh", "disable", "--bash-hook", "disable"])
        self.assertEqual(code, 0, err)
        self.assertFalse(self.zsh_hook.exists())
        self.assertFalse(self.bash_hook.exists())
        self.assertEqual(self.zshrc.read_text(), "")
        for candidate in (self.bashrc, self.home / ".bash_profile"):
            if candidate.exists():
                self.assertNotIn("termrecall", candidate.read_text())

    def test_setup_dry_run_writes_nothing(self):
        code, out, err = self._cli(["setup", "--zsh", "enable", "--dry-run"])
        self.assertEqual(code, 0, err)
        self.assertIn("would", out)
        self.assertFalse(self.zsh_hook.exists())
        self.assertFalse(self.zshrc.exists())

    def test_uninstall_removes_the_standalone_hooks(self):
        (self.home / ".bash_profile").write_text("# login profile\n")
        (self.home / ".bash_profile").chmod(0o600)
        shell_hooks.enable("zsh", self.home, self.env)
        shell_hooks.enable("bash", self.home, self.env)
        self.zshrc.write_text(self.zshrc.read_text() + "export AFTER=1\n")
        env = dict(os.environ, PYTHONPATH=str(SRC), **self.env)
        env.pop("XDG_RUNTIME_DIR", None)
        result = subprocess.run(
            [sys.executable, "-m", "termrecall", "uninstall", "--yes"],
            env=env, capture_output=True, text=True, timeout=120,
        )
        self.assertIn("Removed the zsh hook", result.stdout)
        self.assertIn("Removed the bash hook", result.stdout)
        self.assertFalse(self.zsh_hook.exists())
        self.assertFalse(self.bash_hook.exists())
        self.assertEqual(self.zshrc.read_text(), "export AFTER=1\n")
        for candidate in (self.bashrc, self.home / ".bash_profile"):
            if candidate.exists():
                self.assertNotIn("termrecall", candidate.read_text())


if __name__ == "__main__":
    unittest.main()

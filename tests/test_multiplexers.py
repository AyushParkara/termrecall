# SPDX-License-Identifier: GPL-3.0-or-later

import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from termrecall import cli
from termrecall.multiplexers import (
    TmuxAttachTarget,
    TmuxPane,
    attach_tmux_session,
    inspect_tmux_session,
    list_tmux_panes,
    load_tmux_layout,
    plan_tmux_recreate,
    recreate_tmux_sessions,
    save_tmux_layout,
)


class MultiplexerTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("termrecall.multiplexers.shutil.which", return_value="/usr/bin/tmux"))
        self.enterContext(patch("termrecall.multiplexers._socket_identity", return_value="1:2"))
        self.tmux = self.enterContext(patch("termrecall.multiplexers.subprocess.run"))

    def test_inspect_refuses_a_different_resolved_session(self):
        self.tmux.return_value = subprocess.CompletedProcess([], 0, "$2:3:4:5\n", "")
        with self.assertRaisesRegex(RuntimeError, "could not be verified"):
            inspect_tmux_session("/run/tmux/test.sock", "$1")

    def test_attach_refuses_a_replacement(self):
        self.tmux.side_effect = [
            subprocess.CompletedProcess([], 0, "$1:3:4:5\n", ""),
            subprocess.CompletedProcess([], 0, "$1:6:7:8\n", ""),
        ]
        target = inspect_tmux_session("/run/tmux/test.sock", "$1")
        with self.assertRaisesRegex(RuntimeError, "session has changed"):
            attach_tmux_session(target)
        assert self.tmux.call_count == 2

    def test_attach_checks_identity_on_the_attaching_connection(self):
        self.tmux.side_effect = [
            subprocess.CompletedProcess([], 0, "$1:3:4:5\n", ""),
            subprocess.CompletedProcess([], 0, "$1:3:4:5\n", ""),
            subprocess.CompletedProcess([], 0),
        ]
        target = inspect_tmux_session("/run/tmux/test.sock", "$1")
        assert attach_tmux_session(target) == 0
        (argv,), options = self.tmux.call_args
        assert argv == [
            "/usr/bin/tmux", "-N", "-S", "/run/tmux/test.sock",
            "if-shell", "-F", "-t", "$1",
            "#{==:#{session_id}:#{pid}:#{start_time}:#{session_created},$1:3:4:5}",
            "attach-session -t '$1'", "show-options -v termrecall-refused-session-identity",
        ]
        assert options == {}


class AttachTmuxCliTests(unittest.TestCase):
    def test_only_affirmative_interactive_approval_attaches_the_reviewed_target(self):
        target = TmuxAttachTarget("/run/tmux/test.sock", "$1", "1:2:3:4:5")
        argv = ["attach-tmux", "--socket", target.socket, "--session", target.session_id]
        for preview, answer, status in (
            (True, "", cli.EXIT_OK),
            (False, "no\n", cli.EXIT_REFUSED),
            (False, "yes\n", cli.EXIT_OK),
        ):
            with self.subTest(preview=preview, answer=answer):
                stdin = Mock()
                stdin.isatty.return_value = not preview
                stdin.readline.return_value = answer
                stdout = io.StringIO()
                with (
                    patch("termrecall.multiplexers.inspect_tmux_session", return_value=target) as inspect,
                    patch("termrecall.multiplexers.attach_tmux_session", return_value=0) as attach,
                ):
                    arguments = [*argv, "--preview"] if preview else argv
                    self.assertEqual(cli.run(arguments, stdin, stdout, io.StringIO()), status)
                inspect.assert_called_once_with(target.socket, target.session_id)
                self.assertIn(target.identity, stdout.getvalue())
                if preview:
                    stdin.readline.assert_not_called()
                if answer == "yes\n":
                    attach.assert_called_once_with(target)
                else:
                    attach.assert_not_called()


class TmuxLayoutTests(unittest.TestCase):
    def test_save_and_load_layout_validates_private_mode_and_schema(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "tmux-layout.json"
            meta = "%0 0 0 alpha\n%1 0 1 alpha\n%2 1 0 alpha\n"
            names = "%0 editor\n%1 editor\n%2 logs\n"
            cwds = "%0 /tmp/one\n%1 /tmp/two\n%2 /tmp/three\n"
            with (
                patch("termrecall.multiplexers.shutil.which", return_value="/usr/bin/tmux"),
                patch("termrecall.multiplexers._socket_identity", return_value="1:2"),
                patch("termrecall.multiplexers.subprocess.run", side_effect=[
                    subprocess.CompletedProcess([], 0, meta, ""),
                    subprocess.CompletedProcess([], 0, names, ""),
                    subprocess.CompletedProcess([], 0, cwds, ""),
                ]),
            ):
                saved = save_tmux_layout("/run/tmux/test.sock", out)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            self.assertEqual(load_tmux_layout(out), saved)
            self.assertEqual(len(saved), 3)
            out.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "private owned regular file"):
                load_tmux_layout(out)

    def test_plan_skips_live_sessions_and_missing_dirs(self):
        with TemporaryDirectory() as tmp:
            existing = Path(tmp) / "present"
            existing.mkdir()
            missing = Path(tmp) / "gone"
            panes = (
                TmuxPane("live", 0, "main", 0, str(existing)),
                TmuxPane("work", 0, "code", 0, str(existing)),
                TmuxPane("work", 0, "code", 1, str(missing)),
                TmuxPane("work", 1, "logs", 0, str(existing)),
            )
            with (
                patch("termrecall.multiplexers.shutil.which", return_value="/usr/bin/tmux"),
                patch("termrecall.multiplexers._socket_identity", return_value="1:2"),
                patch("termrecall.multiplexers.subprocess.run",
                      return_value=subprocess.CompletedProcess([], 0, "live\n", "")),
            ):
                plan = plan_tmux_recreate("/run/tmux/test.sock", panes)
            self.assertEqual(plan.argvs, (
                ("/usr/bin/tmux", "-S", "/run/tmux/test.sock", "new-session", "-d",
                 "-s", "work", "-n", "code", "-c", str(existing)),
                ("/usr/bin/tmux", "-N", "-S", "/run/tmux/test.sock", "new-window", "-t", "=work:",
                 "-n", "logs", "-c", str(existing)),
            ))
            self.assertEqual(len(plan.skipped), 2)

    def test_cli_tmux_recreate_requires_approval(self):
        with TemporaryDirectory() as tmp:
            dir_path = Path(tmp) / "proj"
            dir_path.mkdir()
            snap = Path(tmp) / "layout.json"
            snap.write_text(
                f'{{"version":1,"panes":[{{"session":"dev","window_index":0,"window_name":"main","pane_index":0,"cwd":"{dir_path}"}}]}}',
                encoding="utf-8",
            )
            snap.chmod(0o600)
            stdin = Mock()
            stdin.isatty.return_value = True
            stdin.readline.return_value = "n\n"
            stdout = io.StringIO()
            with (
                patch("termrecall.multiplexers.shutil.which", return_value="/usr/bin/tmux"),
                patch("termrecall.multiplexers._socket_identity", side_effect=FileNotFoundError),
                patch("termrecall.multiplexers.recreate_tmux_sessions") as recreate,
            ):
                self.assertEqual(
                    cli.run(["tmux-recreate", "--socket", "/tmp/nonexistent.sock", "--file", str(snap)],
                            stdin, stdout, io.StringIO()),
                    cli.EXIT_REFUSED,
                )
            recreate.assert_not_called()
            self.assertIn("new-session", stdout.getvalue())

    @unittest.skipUnless(shutil.which("tmux"), "tmux is required for real session recreation test")
    def test_real_tmux_save_and_recreate_round_trip(self):
        with TemporaryDirectory(prefix="tr-tmux-") as tmp:
            root = Path(tmp)
            sock = str(root / "tmux.sock")
            snap = root / "layout.json"
            dir_a = root / "project a"
            dir_b = root / "project b"
            dir_c = root / "project c"
            for directory in (dir_a, dir_b, dir_c):
                directory.mkdir()
            tmux = shutil.which("tmux")
            try:
                subprocess.run([tmux, "-S", sock, "new-session", "-d", "-s", "demo",
                                "-n", "editor", "-c", str(dir_a)], check=True)
                subprocess.run([tmux, "-N", "-S", sock, "split-window", "-t", "=demo:",
                                "-c", str(dir_b)], check=True)
                subprocess.run([tmux, "-N", "-S", sock, "new-window", "-t", "=demo:",
                                "-n", "logs", "-c", str(dir_c)], check=True)
                saved = save_tmux_layout(sock, snap)
                self.assertEqual([(p.session, p.window_index, p.window_name, p.pane_index, p.cwd) for p in saved], [
                    ("demo", 0, "editor", 0, str(dir_a)),
                    ("demo", 0, "editor", 1, str(dir_b)),
                    ("demo", 1, "logs", 0, str(dir_c)),
                ])
                # Running recreate against the live server must skip without error.
                self.assertEqual(recreate_tmux_sessions(sock, load_tmux_layout(snap)), 0)
                subprocess.run([tmux, "-N", "-S", sock, "kill-server"], check=True)
                # Recreate all windows and panes after the server stops.
                executed = recreate_tmux_sessions(sock, load_tmux_layout(snap))
                self.assertEqual(executed, 3)
                restored = list_tmux_panes(sock)
                self.assertEqual(restored, saved)
            finally:
                subprocess.run([tmux, "-N", "-S", sock, "kill-server"], check=False,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

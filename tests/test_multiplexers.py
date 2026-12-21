# SPDX-License-Identifier: GPL-3.0-or-later

import io
import subprocess
import unittest
from unittest.mock import Mock, patch

from termrecall import cli
from termrecall.multiplexers import TmuxAttachTarget, attach_tmux_session, inspect_tmux_session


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

# SPDX-License-Identifier: GPL-3.0-or-later

import io
import os
import shlex
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from termrecall.aider_history import read_aider_histories, resolve_aider_history
from termrecall.backends import candidates_from_timestamp
from termrecall.cli import run
from termrecall.model import OutcomeKind
from termrecall.smart_restore import launch_history, prepare_history


class AiderHistoryTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.project = self.home / "project with spaces"
        self.project.mkdir()
        self.chat = self.project / ".aider.chat.history.md"
        self.chat.write_text("#### Check the visible fixture\n\nFixture response.\n", encoding="utf-8")
        self.chat.chmod(0o600)

    def test_native_file_is_selected_without_reading_chat_content(self):
        [record] = read_aider_histories([self.project], {})
        self.assertEqual(record.summary, "")
        self.assertEqual(resolve_aider_history(record.session_id, self.project, self.chat), (
            "aider", "--chat-history-file", str(self.chat), "--restore-chat-history",
        ))
        with patch("termrecall.backends.shutil.which", return_value="/fixture/bin/aider"):
            [candidate] = candidates_from_timestamp(self.home, {}, project=self.project)
        self.assertEqual(shlex.split(candidate.resume_command)[2], str(self.chat))

    def test_changed_chat_does_not_launch_after_review(self):
        with patch("termrecall.backends.shutil.which", return_value="/fixture/bin/aider"):
            prepared = prepare_history(candidates_from_timestamp(self.home, {}, project=self.project))
            self.chat.write_text("#### A different conversation\n", encoding="utf-8")
            adapter = Mock()
            with patch("termrecall.smart_restore.create_history_adapter", return_value=adapter):
                [outcome] = launch_history(prepared, terminal="kitty")
        self.assertEqual(outcome.kind, OutcomeKind.SKIP)
        adapter.plan.assert_not_called()

    def test_cli_cwd_discovers_an_unregistered_project(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"HOME": str(self.home), "TERMRECALL_AIDER_PROJECTS": ""}), patch(
            "termrecall.backends.shutil.which", return_value=None,
        ):
            code = run(["sessions", "--tool", "aider", "--cwd", str(self.project)], io.StringIO(), stdout, stderr)
        self.assertEqual(code, 0)
        self.assertIn("Aider project chat history", stdout.getvalue())
        self.assertIn(str(self.project), stdout.getvalue())

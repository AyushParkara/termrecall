# SPDX-License-Identifier: GPL-3.0-or-later

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from termrecall.adapters.alacritty import AlacrittyAdapter
from termrecall.adapters.base import LaunchItem
from termrecall.adapters.registry import (
    HISTORY_ADAPTERS,
    SUPPORTED_ADAPTERS,
    create_adapter,
    create_history_adapter,
    detect_adapter,
    detect_history_adapter,
)
from termrecall.model import OutcomeKind


class AlacrittyAdapterTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="termrecall alacritty ")
        self.addCleanup(temporary.cleanup)
        self.cwd = Path(temporary.name)
        self.which = {"alacritty": "/fixtures/alacritty", "codex": "/fixtures/codex"}.get

    def test_history_fallback_preserves_workspace_detection(self):
        self.assertIn("alacritty", HISTORY_ADAPTERS)
        self.assertNotIn("alacritty", SUPPORTED_ADAPTERS)
        self.assertIsNone(detect_adapter(self.which))
        with self.assertRaises(ValueError):
            create_adapter("alacritty", self.which)
        self.assertEqual(detect_history_adapter(self.which), "alacritty")
        self.assertIsInstance(create_history_adapter("alacritty", self.which), AlacrittyAdapter)
        both = {"gnome-terminal": "/fixtures/gnome-terminal", "alacritty": "/fixtures/alacritty"}.get
        self.assertEqual(detect_history_adapter(both), "gnome-terminal")

    def test_native_arguments_are_passed_directly_and_shell_opens_without_command(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0))
        adapter = AlacrittyAdapter(self.which, runner)
        argv = ("codex", "resume", "session id", "", "${literal};*")
        native, directory = adapter.plan((
            LaunchItem("native", self.cwd, None, native_argv=argv),
            LaunchItem("directory", self.cwd, None),
        ))
        self.assertEqual(directory.argv, ("/fixtures/alacritty", "--working-directory", str(self.cwd)))
        self.assertEqual(native.argv, (*directory.argv, "-e", *argv))
        result = adapter.execute((native,), "history")
        self.assertEqual(result[0].kind, OutcomeKind.SUCCESS)
        self.assertEqual(runner.call_args.args, (native.argv,))

    def test_missing_directory_and_string_command_never_start_terminal(self):
        runner = Mock()
        adapter = AlacrittyAdapter(self.which, runner)
        items = (
            LaunchItem("missing", self.cwd / "missing", None),
            LaunchItem("string", self.cwd, "codex resume session"),
        )
        outcomes = adapter.execute(adapter.plan(items), "history")
        self.assertEqual([outcome.kind for outcome in outcomes], [OutcomeKind.SKIP, OutcomeKind.SKIP])
        runner.assert_not_called()

    def test_foreground_timeout_is_uncertain(self):
        runner = Mock(side_effect=subprocess.TimeoutExpired("alacritty", 5))
        adapter = AlacrittyAdapter(self.which, runner)
        actions = adapter.plan((LaunchItem("directory", self.cwd, None),))
        self.assertEqual(adapter.execute(actions, "history")[0].kind, OutcomeKind.UNCERTAIN)

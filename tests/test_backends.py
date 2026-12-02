# SPDX-License-Identifier: GPL-3.0-or-later
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from termrecall.backends import _candidate_from_record, relative_time, tool_display_name
from termrecall.sessions import SessionRecord


def iso(delta: timedelta) -> str:
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


class DisplayTests(unittest.TestCase):
    def test_tool_display_names(self):
        self.assertEqual(tool_display_name("claude"), "Claude Code")
        self.assertEqual(tool_display_name("codex"), "Codex")
        self.assertEqual(tool_display_name("newagent"), "newagent")
        self.assertEqual(tool_display_name("", "Shell"), "Shell")

    def test_relative_time_switches_to_a_date_after_a_week(self):
        self.assertEqual(relative_time(iso(timedelta(hours=2))), "2h ago")
        self.assertEqual(relative_time(iso(timedelta(days=3))), "3d ago")
        old = datetime(2025, 3, 12, 12, 0, tzinfo=timezone.utc)
        local = old.astimezone()
        self.assertEqual(relative_time("2025-03-12T12:00:00Z"), f"{local.day} {local:%b %Y}")
        self.assertEqual(relative_time(""), "unknown")


class ResumeReasonTests(unittest.TestCase):
    record = SessionRecord(
        tool="codex", session_id="11111111-2222-4333-8444-555555555555", cwd="/tmp", title="", summary="",
        first_activity="", last_activity="", record_count=1, source_path="", store="default",
        activity_verified=False, unavailable_reason="",
    )

    def test_missing_binary_is_named(self):
        with tempfile.TemporaryDirectory() as empty, mock.patch.dict(os.environ, {"PATH": empty}):
            reason = _candidate_from_record(self.record, source="timestamp").unavailable_reason
        self.assertEqual(reason, "Native resume is unavailable: codex was not found on PATH.")

    def test_help_without_resume_is_named(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ, {"PATH": directory}):
            executable = os.path.join(directory, "codex")
            with open(executable, "w") as handle:
                handle.write("#!/bin/sh\necho 'usage: codex [options]'\n")
            os.chmod(executable, 0o755)
            reason = _candidate_from_record(self.record, source="timestamp").unavailable_reason
        self.assertEqual(reason, "Native resume is unavailable: codex --help does not list resume.")


if __name__ == "__main__":
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import os
from pathlib import Path
import shlex
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from termrecall.backends import candidates_from_timestamp
from termrecall.gemini_history import read_gemini_sessions, resolve_gemini_history


class GeminiHistoryTests(unittest.TestCase):
    session_id = "c0512a3d-6ae7-41f4-80dc-84ad01629ca4"

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.cwd = self.home / "workspace"
        self.cwd.mkdir()
        self.store = self.home / ".gemini"
        self.chats = self.store / "tmp" / "workspace" / "chats"
        self.chats.mkdir(parents=True)
        (self.store / "projects.json").write_text(
            json.dumps({"projects": {str(self.cwd): "workspace"}}), encoding="utf-8",
        )
        self.project_hash = hashlib.sha256(str(self.cwd).encode()).hexdigest()
        self.metadata = {
            "sessionId": self.session_id, "projectHash": self.project_hash,
            "startTime": "2026-10-02T05:30:00+05:30",
        }

    def save(self, directory, suffix="jsonl", label="one"):
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"session-{label}-{self.session_id[:8]}.{suffix}"
        message = {"id": "user-one", "type": "user", "content": [{"text": "Inspect the logs"}]}
        if suffix == "json":
            data = json.dumps({**self.metadata, "messages": [message]})
        else:
            events = [self.metadata, message, {"$set": {"lastUpdated": "2026-10-03T00:00:00Z"}}]
            data = "\n".join(map(json.dumps, events)) + "\n"
        path.write_text(data, encoding="utf-8")
        return path

    def test_registry_jsonl_and_exact_selection(self):
        path = self.save(self.chats)
        [row] = read_gemini_sessions(self.home, {})
        self.assertEqual(row.session_id, self.session_id)
        self.assertEqual(row.source_path, str(path))
        self.assertEqual(row.cwd, str(self.cwd))
        self.assertEqual(row.summary, "Inspect the logs")
        self.assertEqual(row.first_activity, "2026-10-02T00:00:00Z")
        self.assertEqual(row.last_activity, "2026-10-03T00:00:00Z")
        self.assertEqual(resolve_gemini_history(row, self.home, {}), row)
        self.assertIsNone(resolve_gemini_history(row, self.home, {"GEMINI_CLI_HOME": "/elsewhere"}))

    def test_history_picker_pins_the_profile_and_full_uuid(self):
        self.save(self.chats)
        with patch("termrecall.backends.shutil.which", return_value="/fixture/bin/gemini"):
            [candidate] = candidates_from_timestamp(self.home, {"GEMINI_CLI_HOME": str(self.home)})
        self.assertEqual(shlex.split(candidate.resume_command), [
            "env", f"GEMINI_CLI_HOME={self.home}", "SANDBOX=", "gemini", "--resume", self.session_id,
        ])

    def test_legacy_hash_and_duplicate(self):
        legacy = self.store / "tmp" / self.project_hash / "chats"
        self.save(legacy, "json")
        modern = self.save(self.chats)
        [row] = read_gemini_sessions(self.home, {})
        self.assertEqual(row.source_path, str(modern))
        self.assertEqual(row.unavailable_reason, "")
        self.save(self.chats, label="two")
        self.assertIsNone(resolve_gemini_history(row, self.home, {}))

    def test_changed_owner_or_identity(self):
        path = self.save(self.chats, "json")
        [row] = read_gemini_sessions(self.home, {})
        self.metadata["projectHash"] = "another-project"
        self.save(self.chats, path.suffix[1:])
        self.assertIsNone(resolve_gemini_history(row, self.home, {}))
        self.metadata["projectHash"] = self.project_hash
        self.save(self.chats, "json")
        (self.chats.parent / ".project_root").write_text("/another-project", encoding="utf-8")
        self.assertIsNone(resolve_gemini_history(row, self.home, {}))

    def test_missing_registry_entry_recovers_a_unique_ownership_marker(self):
        (self.store / "projects.json").write_text('{"projects": {}}', encoding="utf-8")
        self.save(self.chats)
        (self.chats.parent / ".project_root").write_text(str(self.cwd), encoding="utf-8")
        [row] = read_gemini_sessions(self.home, {})
        self.assertEqual(resolve_gemini_history(row, self.home, {}), row)
        duplicate = self.store / "tmp" / "other-slug"
        duplicate.mkdir()
        (duplicate / ".project_root").write_text(str(self.cwd), encoding="utf-8")
        self.assertIsNone(resolve_gemini_history(row, self.home, {}))

    def test_unregistered_legacy_does_not_guess_a_working_directory(self):
        (self.store / "projects.json").write_text('{"projects": {}}', encoding="utf-8")
        self.save(self.store / "tmp" / self.project_hash / "chats", "json")
        self.assertEqual(read_gemini_sessions(self.home, {}), [])

    def test_total_budget_disables_partial_results_and_exact_resume(self):
        first = self.save(self.chats)
        [row] = read_gemini_sessions(self.home, {})
        self.session_id = "c0512a3d-6ae7-41f4-80dc-84ad01629ca5"
        second = self.save(self.chats, label="two")
        registry_size = (self.store / "projects.json").stat().st_size
        first_size = first.stat().st_size
        self.assertEqual(first_size, second.stat().st_size)
        with patch("termrecall.gemini_history._MAX_SCAN_BYTES", registry_size + first_size + 1):
            [partial] = read_gemini_sessions(self.home, {})
            self.assertIn("total read budget", partial.unavailable_reason)
            self.assertIsNone(resolve_gemini_history(row, self.home, {}))

    def test_symlinks_and_nonregular_files_are_rejected(self):
        saved = self.save(self.chats)
        [row] = read_gemini_sessions(self.home, {})
        link = self.chats / "session-linked.jsonl"
        link.symlink_to(saved)
        self.assertIsNone(resolve_gemini_history(row, self.home, {}))
        os.mkfifo(self.chats / "session-fifo.jsonl")
        [uncertain] = read_gemini_sessions(self.home, {})
        self.assertTrue(uncertain.unavailable_reason)

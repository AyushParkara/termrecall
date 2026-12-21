# SPDX-License-Identifier: GPL-3.0-or-later
"""Native Copilot session history and exact identity checks."""

import json
import os
from pathlib import Path
import shlex
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from termrecall.backends import candidates_from_timestamp
from termrecall.copilot_history import iter_copilot_history, validate_copilot_session


class CopilotHistoryTests(unittest.TestCase):
    session_id = "ec13e13d-af1c-49bd-a1af-0b4af1ee27ea"

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.store = self.home / "copilot-custom"
        self.cwd = self.home / "project's files"
        self.cwd.mkdir()
        self.session = self.store / "session-state" / self.session_id
        self.session.mkdir(parents=True)
        for directory in (self.store, self.session.parent, self.session):
            directory.chmod(0o700)
        self.workspace = self.session / "workspace.yaml"
        self.workspace.write_text(
            f"id: {self.session_id}\ncwd: {json.dumps(str(self.cwd))}\nname: Saved work\n",
            encoding="utf-8",
        )
        self.workspace.chmod(0o600)
        self.events = self.session / "events.jsonl"
        self.write_events()

    def write_events(self, **overrides):
        data = {"sessionId": self.session_id, "context": {"cwd": str(self.cwd)}}
        data.update(overrides)
        rows = [
            {"type": "session.start", "data": data, "timestamp": "2026-12-01T01:00:00Z"},
            {"type": "user.message", "data": {"content": "Find the\n issue"}},
            {"type": "session.shutdown", "timestamp": "2026-12-02T01:00:00Z"},
        ]
        self.events.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        self.events.chmod(0o600)

    def records(self):
        return list(iter_copilot_history(self.home, {"COPILOT_HOME": str(self.store)}))

    def verify(self, session_id=None, cwd=None, store=None):
        return validate_copilot_session(
            session_id or self.session_id, str(cwd or self.cwd), str(store or self.store),
        )

    def test_discovery_and_exact_lookup_use_custom_store(self):
        self.assertEqual(list(iter_copilot_history(self.home, {})), [])
        record, = self.records()
        self.assertEqual(record.session_id, self.session_id)
        self.assertEqual(record.cwd, str(self.cwd))
        self.assertEqual(record.store, str(self.store))
        self.assertEqual(record.source_path, str(self.events))
        self.assertEqual(record.title, "Saved work")
        self.assertEqual(record.summary, "Find the issue")
        self.assertTrue(record.last_activity.startswith("2026-12-02T01:00:00"))
        self.assertTrue(self.verify())
        self.assertFalse(self.verify(session_id=self.session_id[:8]))
        self.assertFalse(self.verify(cwd=self.home))
        self.assertFalse(self.verify(store=self.home / ".copilot"))

    def test_identity_is_revalidated_from_both_files(self):
        self.assertTrue(self.verify())
        self.write_events(context={"cwd": str(self.home)})
        self.assertEqual(self.records(), [])
        self.assertFalse(self.verify())

    def test_history_picker_pins_exact_uuid_and_store(self):
        with patch("termrecall.backends.shutil.which", return_value="/fixture/bin/copilot"):
            [candidate] = candidates_from_timestamp(self.home, {"COPILOT_HOME": str(self.store)})
        self.assertEqual(shlex.split(candidate.resume_command), [
            "env", f"COPILOT_HOME={self.store}", "copilot", "--session-id", self.session_id,
        ])
        self.write_events(sessionId="ec13e13d-af1c-49bd-a1af-0b4af1ee27e0")
        self.assertFalse(self.verify())
        self.write_events()
        with self.workspace.open("a", encoding="utf-8") as stream:
            stream.write(f"id: {self.session_id}\n")
        self.assertFalse(self.verify())

    def test_symlinks_and_unsafe_file_modes_fail_closed(self):
        alias = self.home / "alias"
        alias.symlink_to(self.store, target_is_directory=True)
        self.assertFalse(self.verify(store=alias))
        self.events.chmod(0o666)
        self.assertFalse(self.verify())
        self.assertEqual(self.records(), [])
        unsafe_session = self.store / "session-state" / "ec13e13d-af1c-49bd-a1af-0b4af1ee27e0"
        unsafe_session.symlink_to(self.session, target_is_directory=True)
        self.assertFalse(self.verify(session_id=unsafe_session.name))
        fifo_session = self.store / "session-state" / "ec13e13d-af1c-49bd-a1af-0b4af1ee27e1"
        fifo_session.mkdir(mode=0o700)
        os.mkfifo(fifo_session / "workspace.yaml", mode=0o600)
        self.assertFalse(self.verify(session_id=fifo_session.name))

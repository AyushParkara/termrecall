# SPDX-License-Identifier: GPL-3.0-or-later
import json
import os
import tempfile
import unittest
from pathlib import Path

from termrecall import sessions
from termrecall.sessions import list_sessions

UUID = "9f1c2d3e-1111-2222-3333-444455556666"
OTHER = "0a1b2c3d-4444-5555-6666-777788889999"


def write_jsonl(path: Path, records: list[dict]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(record) + "\n" for record in records))
    return path


class GenericDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def discover(self):
        return list_sessions(home=lambda: self.home, env={})

    def test_logs_with_uuid_and_cwd_are_not_conversations(self):
        write_jsonl(self.home / ".someeditor/data/logs" / f"{UUID}.jsonl", [
            {"cwd": f"{self.home}/proj", "timestamp": "2026-12-02T08:00:00Z", "message": "extension host started"},
        ])
        self.assertEqual(self.discover(), [])

    def test_unknown_agent_with_messages_is_discovered(self):
        write_jsonl(self.home / ".newagent/sessions" / f"{UUID}.jsonl", [
            {"type": "session", "id": UUID, "cwd": f"{self.home}/proj", "timestamp": "2026-12-02T08:00:00Z"},
            {"role": "user", "content": "fix the failing build", "timestamp": "2026-12-02T08:01:00Z"},
            {"role": "assistant", "content": "On it.", "timestamp": "2026-12-02T08:02:00Z"},
        ])
        found = self.discover()
        self.assertEqual([(r.tool, r.session_id) for r in found], [("newagent", UUID)])

    def test_known_log_directories_are_skipped(self):
        write_jsonl(self.home / ".vscode-server/data" / f"{OTHER}.jsonl", [
            {"cwd": f"{self.home}/proj", "role": "user", "content": "telemetry"},
        ])
        self.assertEqual(self.discover(), [])


class StoreCapTests(unittest.TestCase):
    def test_cap_keeps_newest_files_and_reports_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            root = home / ".codex/sessions/2026/12/02"
            ids = []
            for index in range(12):
                session_id = f"00000000-0000-4000-8000-{index:012d}"
                ids.append(session_id)
                path = write_jsonl(root / f"rollout-2026-12-02T08-00-{index:02d}-{session_id}.jsonl", [
                    {"type": "session_meta", "payload": {"id": session_id, "cwd": f"{home}/p", "timestamp": "2026-12-02T08:00:00Z"}},
                    {"type": "response_item", "payload": {"role": "user", "content": "hello"}, "timestamp": f"2026-12-02T08:00:{index:02d}Z"},
                ])
                os.utime(path, (1_700_000_000 + index, 1_700_000_000 + index))
            old_cap = sessions._MAX_FILES_PER_STORE
            sessions._MAX_FILES_PER_STORE = 5
            try:
                found = list_sessions("codex", home=lambda: home, env={})
                truncated = sessions.truncated_stores()
            finally:
                sessions._MAX_FILES_PER_STORE = old_cap
            self.assertEqual(sorted(r.session_id for r in found), sorted(ids[-5:]))
            self.assertEqual(len(truncated), 1)
            self.assertEqual(truncated[0][1:], (5, 12))


if __name__ == "__main__":
    unittest.main()

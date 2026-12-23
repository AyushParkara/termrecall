# SPDX-License-Identifier: GPL-3.0-or-later
"""CLI tests for the T3 binding commands.

The bind action is exercised through its real seams: only the observation
source, the process-evidence reader, the provider-state reader and the private
state path are replaced with synthetic ones.
"""

from datetime import datetime, timezone
import fcntl
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from termrecall.agent_inventory import AgentInstance, OriginEvidence, TerminalAttachment
from termrecall.cli import EXIT_FAILURE, EXIT_OK, EXIT_REFUSED, build_parser, run
from termrecall.t3_binding import (
    EvidenceUnavailable, ProcessEvidence, RefusalReason, StateUnavailable, T3StateReader, ThreadState,
    bind_observation, load_binding_state,
)
from termrecall.t3_reference import T3ThreadReference

BOOT = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
ENVIRONMENT = "env-01"
THREAD_A = "thread-a"
THREAD_B = "thread-b"
NOW = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)


class FakeState(T3StateReader):
    def __init__(self, threads=None):
        self.threads = dict(threads or {})

    def environment_id(self) -> str:
        return ENVIRONMENT

    def thread_state(self, thread_id: str) -> ThreadState:
        return self.threads.get(thread_id, ThreadState.UNKNOWN)


class StubEvidence:
    def __init__(self, mapping=None):
        self.mapping = dict(mapping or {})

    def __call__(self, pid: int) -> ProcessEvidence:
        item = self.mapping.get(pid)
        if item is None:
            raise EvidenceUnavailable(RefusalReason.PROCESS_GONE, f"no process directory for pid {pid}")
        if isinstance(item, BaseException):
            raise item
        return item


def row(pid: int, start_time: int, tool: str = "pi") -> AgentInstance:
    return AgentInstance(pid, start_time, tool, OriginEvidence(), TerminalAttachment.NONE)


class T3BindingCommandTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(os.path.realpath(directory.name))
        self.state_dir = self.root / "state"
        self.path = self.state_dir / "t3-bindings.json"

    def run_cli(self, argv, *, rows=(row(4242, 987654),), evidence=None, state=None, stdin=None):
        out, err = StringIO(), StringIO()
        evidence = evidence or StubEvidence({4242: ProcessEvidence(987654, THREAD_A)})
        state = state or FakeState({THREAD_A: ThreadState.ACTIVE})
        with patch("termrecall.t3_binding.binding_path", return_value=self.path), patch(
            "termrecall.t3_binding.default_evidence_reader", return_value=evidence,
        ), patch("termrecall.t3_binding.default_state_reader", return_value=state), patch(
            "termrecall.paths.read_boot_id", return_value=BOOT,
        ), patch("termrecall.agent_inventory.live_agent_instances", return_value=tuple(rows)):
            status = run(list(argv), stdin or StringIO(), out, err)
        return status, out.getvalue(), err.getvalue()

    def seed(self):
        bind_observation(
            type("Observation", (), {"boot_id": BOOT, "rows": (row(4242, 987654),)})(),
            path=self.path,
            evidence_reader=StubEvidence({4242: ProcessEvidence(987654, THREAD_A)}),
            state_reader=FakeState({THREAD_A: ThreadState.ACTIVE}),
            current_boot_id=BOOT, now=NOW,
        )

    def test_bindings_command_reports_an_empty_state(self):
        status, out, err = self.run_cli(["t3-bindings"])
        self.assertEqual((status, err), (EXIT_OK, ""))
        self.assertIn("No verified T3 thread bindings recorded.", out)

    def test_bindings_command_lists_bindings_and_refusals(self):
        status, out, _ = self.run_cli(["t3-bind"], rows=(row(4242, 987654), row(4243, 987655)),
                                       evidence=StubEvidence({4242: ProcessEvidence(987654, THREAD_A)}))
        self.assertEqual(status, EXIT_OK)
        self.assertIn(f"bound   pid 4242 (pi) · https://app.t3.codes/threads/{ENVIRONMENT}/{THREAD_A}", out)
        self.assertIn("refused pid 4243 (pi) · process-gone", out)

        status, out, _ = self.run_cli(["t3-bindings", "--json"])
        self.assertEqual(status, EXIT_OK)
        payload = json.loads(out)
        self.assertEqual([item["pid"] for item in payload["bindings"]], [4242])
        self.assertEqual(payload["bindings"][0]["thread_id"], THREAD_A)
        self.assertEqual([item["pid"] for item in payload["refusals"]], [4243])

    def test_bindings_command_reports_an_unusable_file(self):
        self.state_dir.mkdir()
        self.path.write_text("{}", encoding="ascii")
        os.chmod(self.path, 0o600)
        status, _, err = self.run_cli(["t3-bindings"])
        self.assertEqual(status, EXIT_FAILURE)
        self.assertIn("binding-state-unreadable", err)

    def test_bind_action_writes_one_private_file(self):
        status, out, err = self.run_cli(["t3-bind"])
        self.assertEqual((status, err), (EXIT_OK, ""))
        self.assertIn("bound   pid 4242", out)
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertEqual(len(load_binding_state(self.path).bindings), 1)

    def test_bind_dry_run_writes_nothing(self):
        status, out, _ = self.run_cli(["t3-bind", "--dry-run"])
        self.assertEqual(status, EXIT_OK)
        self.assertIn("Dry run: no bindings file was written.", out)
        self.assertFalse(self.path.exists())
        self.assertFalse(self.state_dir.exists())

    def test_bind_reports_json_decisions(self):
        status, out, _ = self.run_cli(["t3-bind", "--json"])
        self.assertEqual(status, EXIT_OK)
        payload = json.loads(out)
        self.assertTrue(payload["persisted"])
        self.assertEqual(payload["decisions"][0]["outcome"], "bound")
        self.assertEqual(payload["decisions"][0]["url"],
                         f"https://app.t3.codes/threads/{ENVIRONMENT}/{THREAD_A}")

    def test_bind_refuses_when_the_private_state_is_locked(self):
        self.state_dir.mkdir()
        fd = os.open(self.state_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            status, _, err = self.run_cli(["t3-bind"])
        finally:
            os.close(fd)
        self.assertEqual(status, EXIT_REFUSED)
        self.assertIn("binding-state-locked", err)
        self.assertFalse(self.path.exists())

    def test_bind_reports_an_unreadable_provider_state(self):
        class BrokenState(T3StateReader):
            def environment_id(self):
                raise StateUnavailable(RefusalReason.ENVIRONMENT_ID_UNAVAILABLE, "environment-id is absent")

            def thread_state(self, thread_id):
                raise StateUnavailable(RefusalReason.STATE_UNREADABLE, "absent")

        status, out, _ = self.run_cli(["t3-bind"], state=BrokenState())
        self.assertEqual(status, EXIT_OK)
        self.assertIn("environment-id-unavailable", out)
        self.assertEqual(load_binding_state(self.path).bindings, ())

    def test_bind_never_opens_a_browser_or_launches_anything(self):
        with patch("webbrowser.open", side_effect=AssertionError("no browser")), patch(
            "subprocess.Popen", side_effect=AssertionError("no launch"),
        ), patch("subprocess.run", side_effect=AssertionError("no launch")):
            status, _, _ = self.run_cli(["t3-bind"])
        self.assertEqual(status, EXIT_OK)

    def test_unbind_releases_only_the_named_thread(self):
        self.run_cli(["t3-bind"], rows=(row(4242, 987654), row(4243, 987655)),
                      evidence=StubEvidence({
                          4242: ProcessEvidence(987654, THREAD_A),
                          4243: ProcessEvidence(987655, THREAD_B),
                      }),
                      state=FakeState({THREAD_A: ThreadState.ACTIVE, THREAD_B: ThreadState.ACTIVE}))
        status, out, _ = self.run_cli(["t3-unbind", f"https://app.t3.codes/threads/{ENVIRONMENT}/{THREAD_A}"])
        self.assertEqual(status, EXIT_OK)
        self.assertIn("Released 1 stored binding(s)", out)
        remaining = load_binding_state(self.path).bindings
        self.assertEqual([binding.reference.thread_id for binding in remaining], [THREAD_B])

    def test_unbind_of_an_unknown_thread_changes_nothing(self):
        self.seed()
        before = self.path.read_bytes()
        status, out, _ = self.run_cli(["t3-unbind", f"https://app.t3.codes/threads/{ENVIRONMENT}/thread-z"])
        self.assertEqual(status, EXIT_OK)
        self.assertIn("No stored binding matches that T3 thread.", out)
        self.assertEqual(self.path.read_bytes(), before)

    def test_unbind_dry_run_reports_without_writing(self):
        self.seed()
        before = self.path.read_bytes()
        status, out, _ = self.run_cli(
            ["t3-unbind", f"https://app.t3.codes/threads/{ENVIRONMENT}/{THREAD_A}", "--dry-run"])
        self.assertEqual(status, EXIT_OK)
        self.assertIn("Would release 1 stored binding(s)", out)
        self.assertEqual(self.path.read_bytes(), before)

    def test_unbind_rejects_a_malformed_link(self):
        self.seed()
        for url in ("thread-a", f"https://app.t3.codes/threads/{ENVIRONMENT}/", "https://evil.invalid/threads/a/b"):
            with self.subTest(url=url):
                status, _, err = self.run_cli(["t3-unbind", url])
                self.assertEqual(status, EXIT_FAILURE)
                self.assertIn("error:", err)

    def test_existing_commands_are_unchanged(self):
        import argparse

        subparsers = [action for action in build_parser()._actions
                      if isinstance(action, argparse._SubParsersAction)][0]
        for command in ("status", "live", "ttys", "agents", "list", "restore", "sessions", "providers",
                        "open-t3-thread", "remember-t3-thread", "forget-t3-thread", "t3-threads",
                        "doctor", "setup", "autostart", "uninstall", "chooser"):
            self.assertIn(command, subparsers.choices)

        bookmarks = self.root / "t3-bookmarks.json"
        out, err = StringIO(), StringIO()
        with patch("termrecall.t3_bookmarks.bookmark_path", return_value=bookmarks):
            status = run(["t3-threads"], StringIO(), out, err)
        self.assertEqual(status, EXIT_OK)
        self.assertIn("No T3 thread links saved.", out.getvalue())

        # open-t3-thread still needs interactive approval and still opens no
        # browser without it.
        out, err = StringIO(), StringIO()
        with patch("webbrowser.open", side_effect=AssertionError("no browser")):
            status = run(["open-t3-thread", f"https://app.t3.codes/threads/{ENVIRONMENT}/{THREAD_A}"],
                         StringIO(), out, err)
        self.assertEqual(status, EXIT_REFUSED)
        self.assertIn("requires interactive approval", err.getvalue())


if __name__ == "__main__":
    unittest.main()

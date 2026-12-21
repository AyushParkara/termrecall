from pathlib import Path
import unittest

from termrecall.adapters.base import LaunchItem
from termrecall.adapters.gnome import GnomeTerminalAdapter


class GnomeTabMetadataTests(unittest.TestCase):
    def setUp(self):
        self.adapter = GnomeTerminalAdapter(lambda name: f"/usr/bin/{name}")

    def test_metadata_is_passed_as_literal_options_before_zsh(self):
        item = LaunchItem(
            "tab", Path("/"), None, shell_kind="zsh",
            title="--help $(echo title)", gnome_profile="Work  profile",
        )
        (action,) = self.adapter.plan([item])
        separator = action.argv.index("--")
        self.assertEqual(action.argv[separator - 2:separator], (
            "--title=--help $(echo title)", "--profile=Work  profile",
        ))
        self.assertEqual(action.argv[separator + 1], "/usr/bin/zsh")

    def test_unsafe_metadata_leaves_legacy_launch_unchanged(self):
        legacy = LaunchItem("tab", Path("/"), None)
        for title, profile in (("\x1b]0;title", "Work\nprofile"), ("x" * 65, "x" * 49)):
            with self.subTest(title=title, profile=profile):
                item = LaunchItem("tab", Path("/"), None, title=title, gnome_profile=profile)
                self.assertEqual(self.adapter.plan([item]), self.adapter.plan([legacy]))

    def test_capture_round_trip_reaches_recovery_review_and_launch(self):
        from termrecall.model import ProcessIdentity, ShellRecord, Snapshot, snapshot_from_dict, snapshot_to_dict
        from termrecall.protocol import (
            EventRequest, EventType, LocalEvent, Operation, _item, _item_dict,
            decode_local_frame, decode_request, encode_local_frame, encode_request,
        )
        from termrecall.recovery import build_attempt, reconcile, record_from_workspace
        from termrecall.server import TermRecallServer
        from termrecall.state import EngineState, Registration, apply_event

        boot = "123e4567-e89b-12d3-a456-426614174000"
        identity = ProcessIdentity(boot, 1234, 5678)
        shell_id = "shell-identifier-1"
        capability = "c" * 43
        shell = ShellRecord(shell_id, identity, "gnome-terminal", "/", 0, None, None)
        baseline = Snapshot(1, 0, 1.0, (shell,))
        self.assertEqual(snapshot_from_dict(snapshot_to_dict(baseline)), baseline)
        state = EngineState(baseline, {shell_id: Registration(capability, identity, 0)}, 0)
        event = LocalEvent(EventType.TAB_META, shell_id, title="Build logs", profile="Work  profile")
        decoded = decode_local_frame(encode_local_frame(event))
        request = EventRequest(
            Operation.TAB_META, shell_id, capability, identity, 1,
            title=decoded.title, profile=decoded.profile,
        )
        captured = apply_event(state, decode_request(encode_request(request)))
        snapshot = snapshot_from_dict(snapshot_to_dict(captured.snapshot))
        workspace = reconcile(snapshot, "new", lambda _: self.fail("unexpected PID probe"), Path("/"))
        (item,) = workspace.items
        view = _item(_item_dict(TermRecallServer._recovery_view(item, Path("/"))))
        self.assertEqual((view.title, view.profile), ("Build logs", "Work  profile"))
        record = record_from_workspace(workspace, snapshot)
        _, (action,) = build_attempt(record, (item.item_id,), set(), self.adapter, lambda name: name)
        self.assertIn("--title=Build logs", action.argv)
        self.assertIn("--profile=Work  profile", action.argv)
        self.assertEqual(dict(action.environment), {
            "TERMRECALL_RESTORE_TITLE": "Build logs",
            "TERMRECALL_RESTORE_PROFILE": "Work  profile",
        })

    def test_bash_hook_adopts_and_clears_metadata(self):
        import json
        import os
        import subprocess

        hook = Path(__file__).resolve().parents[1] / "src/termrecall/data/bash/termrecall.bash"
        script = r'''
exec {TERMRECALL_BRIDGE_FD}>/dev/null
source "$1"
unset TERMRECALL_BRIDGE_PID
__termrecall_queue() { printf '%s\n' "$1"; }
__termrecall_prompt
termrecall_title 'Test $(printf evaluated)'
__termrecall_prompt
printf '%s\n' "${PS1@P}"
termrecall_title
__termrecall_prompt
'''
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-ic", script, "bash", str(hook)],
            env=os.environ | {
                "GNOME_TERMINAL_SCREEN": "/org/gnome/Terminal/screen/test",
                "TERMRECALL_BRIDGE_PID": "placeholder",
                "TERMRECALL_RESTORE_TITLE": "Original",
                "TERMRECALL_RESTORE_PROFILE": "Work  profile",
                "SSH_CONNECTION": "", "SSH_CLIENT": "", "SSH_TTY": "",
                "PS1": "$ ",
            },
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        frames = [
            json.loads(line) for line in result.stdout.splitlines()
            if line.startswith('{"schema_version":1,"type":"tab_meta"')
        ]
        self.assertEqual([frame["title"] for frame in frames], [
            "Original", "Test $(printf evaluated)", "",
        ])
        self.assertEqual([frame["profile"] for frame in frames], ["Work  profile"] * 3)
        self.assertIn("\x1b]0;Test $(printf evaluated)\x07", result.stdout)

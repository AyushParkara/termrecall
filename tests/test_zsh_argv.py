# SPDX-License-Identifier: GPL-3.0-or-later
"""A captured Zsh command replays only from an argv the shell proved.

These tests cover the three outcomes the replay path must distinguish:

* positive  - a literal line records an exact, argument-preserving argv;
* ambiguous - anything Zsh would expand, glob, comment or split differently
              records no argv at all, so nothing can be replayed from it;
* refusal   - a command with no provable argv falls back to its directory,
              a replay never launches without an interactive terminal, and no
              layer ever invents a command from a process name or a display
              string.
"""
from __future__ import annotations

import shlex
import tempfile
import unittest
from pathlib import Path

from termrecall.adapters._launch import _ZSH_REPLAY, zsh_launch
from termrecall.adapters.base import LaunchItem
from termrecall.model import (
    CommandDisposition, CommandRecord, MAX_ARGV_ITEMS, ProcessIdentity, RecoveryItemRecord,
    RecoveryRecord, RestorationLevel, ShellRecord, Snapshot, snapshot_from_dict, snapshot_to_dict,
)
from termrecall.protocol import (
    EventRequest, EventType, LocalEvent, Operation, _item, _item_dict,
    decode_local_frame, decode_request, encode_local_frame, encode_request,
)
from termrecall.recovery import (
    build_attempt, captured_agent_tool, reconcile, record_from_workspace, reviewed_replay_argv,
)
from termrecall.server import TermRecallServer
from termrecall.state import EngineState, Registration, apply_event
from termrecall.store import SnapshotStore
from termrecall.zsh_argv import (
    REVIEWABLE_ARGV_WORD_RE, ZshArgvError, literal_argv, reviewable_argv, verify_zsh_argv,
)

BOOT = "123e4567-e89b-12d3-a456-426614174000"
IDENTITY = ProcessIdentity(BOOT, 1234, 5678)
SHELL_ID = "shell-identifier-1"
CAPABILITY = "c" * 43

# An empty argument and an argument with spaces are the two words a naive
# re-parse silently destroys, so they appear in nearly every positive case.
EXACT_ARGV = ("printf", "hello", "", "two words")
EXACT_TEXT = "printf hello '' 'two words'"


def _command(text: str, argv: tuple[str, ...] | None = None, *,
             disposition: CommandDisposition = CommandDisposition.REPLAYABLE,
             active: bool = True) -> CommandRecord:
    return CommandRecord(1, text, text, disposition, active, argv)


def _shell(command: CommandRecord | None, *, shell_kind: str | None = "zsh",
           adapter: str = "gnome-terminal", cwd: str = "/project",
           identity: ProcessIdentity | None = None) -> ShellRecord:
    return ShellRecord(SHELL_ID, identity or ProcessIdentity("old", 42, 12), adapter, cwd, 1,
                       command, None, shell_kind=shell_kind)


def _state(shell: ShellRecord) -> EngineState:
    return EngineState(
        Snapshot(1, 0, 1.0, (shell,)),
        {shell.shell_id: Registration(CAPABILITY, shell.identity, 0)},
        0,
    )


class LiteralArgvTests(unittest.TestCase):
    """The scanner must reproduce the words Zsh executes, or refuse."""

    def test_literal_words_tokenize_exactly(self):
        cases = {
            "printf hello world": ("printf", "hello", "world"),
            "printf 'two words' plain": ("printf", "two words", "plain"),
            'printf "two words" plain': ("printf", "two words", "plain"),
            "printf '' x": ("printf", "", "x"),
            'printf "" x': ("printf", "", "x"),
            "printf a\\ b": ("printf", "a b"),
            "printf 'a $HOME *'": ("printf", "a $HOME *"),
            'printf "say \\"hi\\""': ("printf", 'say "hi"'),
            "printf a-b_c.d/e+f": ("printf", "a-b_c.d/e+f"),
            # Adjacent quoted and unquoted text is one word, exactly as Zsh
            # builds it: '': is a single argument spelled with an empty quote.
            "printf '':": ("printf", ":"),
            "printf\thello\t''\t:": ("printf", "hello", "", ":"),
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(literal_argv(text), expected)

    def test_every_expansion_construct_is_refused(self):
        ambiguous = [
            "printf $HOME", "printf ${HOME}", "printf $(date)", "printf `date`",
            "printf *", "printf ?", "printf [a-z]", "printf {a,b}", "printf ~",
            "printf =ls", "printf #comment", "printf !history", "printf ^caret",
            "printf >out", "printf <in", "printf a|b", "printf a;b", "printf a&b",
            "printf (a)", "printf a\nb", 'printf "$HOME"', 'printf "$(date)"',
            "printf 'unterminated", 'printf "unterminated', "printf trailing\\",
            "printf a\\;b", 'printf "a\nb"', "printf \x01control", "printf \x7fdelete",
            "", "   ", "\t",
        ]
        for text in ambiguous:
            with self.subTest(text=text):
                with self.assertRaises(ZshArgvError):
                    literal_argv(text)

    def test_a_refused_line_is_never_partially_tokenized(self):
        # One unprovable word must refuse the whole line, not yield the words
        # that happened to be literal.
        with self.assertRaises(ZshArgvError):
            literal_argv("printf hello $HOME world")


class VerifyZshArgvTests(unittest.TestCase):
    def test_matching_argv_is_returned_unchanged(self):
        self.assertEqual(verify_zsh_argv(EXACT_TEXT, EXACT_ARGV), EXACT_ARGV)
        self.assertEqual(verify_zsh_argv("printf", ("printf",)), ("printf",))

    def test_empty_and_spaced_arguments_survive_verification(self):
        argv = ("printf", "", "two words", "")
        self.assertEqual(verify_zsh_argv(shlex.join(argv), argv), argv)

    def test_argv_that_does_not_match_the_text_is_refused(self):
        mismatches = [
            ("printf hello", ("printf", "hello", "extra")),
            ("printf hello world", ("printf", "world", "hello")),
            ("printf hello", ("printf", "hello ")),
            ("printf hello", ("printf",)),
            ("printf 'two words'", ("printf", "two", "words")),
            ("printf ''", ("printf", "x")),
        ]
        for text, argv in mismatches:
            with self.subTest(text=text, argv=argv):
                with self.assertRaises(ZshArgvError):
                    verify_zsh_argv(text, argv)

    def test_malformed_argv_is_refused(self):
        cases = [
            ("printf hello", ()),
            ("printf hello", ("", "hello")),
            ("printf hello", ("printf", 1)),
            ("printf hello", ("printf", "hel\x01lo")),
            ("printf hello", ("printf", "x" * 5000)),
            ("printf hello", tuple(f"w{index}" for index in range(MAX_ARGV_ITEMS + 1))),
            ("printf hello", "printf hello"),
        ]
        for text, argv in cases:
            with self.subTest(argv=argv):
                with self.assertRaises(ZshArgvError):
                    verify_zsh_argv(text, argv)

    def test_an_ambiguous_text_is_refused_even_with_a_matching_argv(self):
        # The shell would report the words it executed; the scanner cannot
        # prove them from the text, so the pair is refused rather than trusted.
        with self.assertRaises(ZshArgvError):
            verify_zsh_argv("printf $HOME", ("printf", "/home/user"))


class ReviewableArgvTests(unittest.TestCase):
    def test_safe_words_are_reviewable(self):
        argv = ("printf", "hello", "", "two words", "/usr/bin/printf", "a-b_c.d+e")
        self.assertEqual(reviewable_argv(argv), argv)

    def test_words_that_cannot_be_shown_are_not_reviewable(self):
        for word in ("$HOME", "a|b", "a;b", "a&b", "a>b", '"quoted"', "a*b", "café", "x" * 161):
            with self.subTest(word=word):
                self.assertIsNone(reviewable_argv(("printf", word)))

    def test_an_empty_argv_is_not_reviewable(self):
        self.assertIsNone(reviewable_argv(()))

    def test_the_review_pattern_allows_an_empty_word(self):
        self.assertIsNotNone(REVIEWABLE_ARGV_WORD_RE.fullmatch(""))
        self.assertIsNone(REVIEWABLE_ARGV_WORD_RE.fullmatch("a\nb"))


class CommandRecordArgvTests(unittest.TestCase):
    def test_recorded_argv_round_trips_through_a_snapshot(self):
        record = _command(EXACT_TEXT, EXACT_ARGV)
        shell = _shell(record)
        encoded = snapshot_to_dict(Snapshot(1, 1, 1.0, (shell,)))
        self.assertEqual(encoded["shells"][0]["command"]["argv"], list(EXACT_ARGV))
        self.assertEqual(snapshot_from_dict(encoded).shells[0].command.argv, EXACT_ARGV)

    def test_a_legacy_command_without_argv_still_decodes(self):
        shell = _shell(_command(EXACT_TEXT))
        encoded = snapshot_to_dict(Snapshot(1, 1, 1.0, (shell,)))
        self.assertNotIn("argv", encoded["shells"][0]["command"])
        self.assertIsNone(snapshot_from_dict(encoded).shells[0].command.argv)

    def test_an_invalid_recorded_argv_is_rejected(self):
        cases = [
            (),
            ("", "hello"),
            tuple("w" for _ in range(MAX_ARGV_ITEMS + 1)),
            ("printf", "hel\x01lo"),
            ("printf", "x" * 5000),
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                with self.assertRaises(ValueError):
                    _command(EXACT_TEXT, argv)

    def test_a_redacted_command_never_carries_argv(self):
        with self.assertRaises(ValueError):
            _command("printf secret", EXACT_ARGV, disposition=CommandDisposition.REDACTED)


class CaptureGateTests(unittest.TestCase):
    """The service accepts an argv only from a Zsh shell that can prove it."""

    def _capture(self, command: str, argv: tuple[str, ...] | None, *,
                 shell_kind: str | None = "zsh") -> CommandRecord | None:
        shell = _shell(None, shell_kind=shell_kind, identity=IDENTITY)
        request = EventRequest(
            Operation.COMMAND_STARTED, SHELL_ID, CAPABILITY, IDENTITY, 1,
            command_sequence=1, command=command, argv=argv,
        )
        captured = apply_event(_state(shell), decode_request(encode_request(request)))
        return captured.snapshot.shells[0].command

    def test_a_provable_zsh_argv_is_recorded(self):
        command = self._capture(EXACT_TEXT, EXACT_ARGV)
        self.assertIsNotNone(command)
        self.assertEqual(command.argv, EXACT_ARGV)
        self.assertEqual(command.disposition, CommandDisposition.REPLAYABLE)

    def test_an_argv_that_does_not_match_the_text_is_not_recorded(self):
        command = self._capture("printf hello", ("printf", "hello", "extra"))
        self.assertIsNotNone(command)
        self.assertIsNone(command.argv)

    def test_an_expanding_line_is_not_recorded_with_an_argv(self):
        command = self._capture("printf $HOME", ("printf", "/home/user"))
        self.assertIsNotNone(command)
        self.assertIsNone(command.argv)

    def test_a_non_zsh_shell_never_records_an_argv(self):
        command = self._capture(EXACT_TEXT, EXACT_ARGV, shell_kind=None)
        self.assertIsNotNone(command)
        self.assertIsNone(command.argv)

    def test_an_unsafe_command_never_records_an_argv(self):
        command = self._capture("touch file", ("touch", "file"))
        self.assertIsNotNone(command)
        self.assertEqual(command.disposition, CommandDisposition.UNSAFE)
        self.assertIsNone(command.argv)

    def test_a_capture_without_argv_records_no_argv(self):
        command = self._capture(EXACT_TEXT, None)
        self.assertIsNotNone(command)
        self.assertIsNone(command.argv)


class ProtocolArgvTests(unittest.TestCase):
    def test_a_local_frame_carries_argv_exactly(self):
        event = LocalEvent(EventType.COMMAND_STARTED, SHELL_ID, command_sequence=1,
                           command=EXACT_TEXT, argv=EXACT_ARGV)
        decoded = decode_local_frame(encode_local_frame(event))
        self.assertEqual(decoded.argv, EXACT_ARGV)
        self.assertEqual(decoded.command, EXACT_TEXT)

    def test_a_legacy_frame_without_argv_still_decodes(self):
        event = LocalEvent(EventType.COMMAND_STARTED, SHELL_ID, command_sequence=1,
                           command=EXACT_TEXT)
        self.assertIsNone(decode_local_frame(encode_local_frame(event)).argv)

    def test_a_frame_with_an_invalid_argv_is_rejected(self):
        for argv in ([], [""], ["printf", 1], [f"w{index}" for index in range(MAX_ARGV_ITEMS + 1)]):
            with self.subTest(argv=argv):
                raw = (
                    '{"schema_version":1,"type":"command_started","shell_id":"%s",'
                    '"command_sequence":1,"command":"printf hello","argv":%s}'
                    % (SHELL_ID, __import__("json").dumps(argv))
                ).encode()
                with self.assertRaises(ValueError):
                    decode_local_frame(raw)

    def test_argv_is_rejected_on_any_other_event(self):
        raw = (
            '{"schema_version":1,"type":"prompt_ready","shell_id":"%s","cwd":"/tmp",'
            '"argv":["printf","hello"]}' % SHELL_ID
        ).encode()
        with self.assertRaises(ValueError):
            decode_local_frame(raw)

    def test_a_service_request_round_trips_argv(self):
        request = EventRequest(
            Operation.COMMAND_STARTED, SHELL_ID, CAPABILITY, IDENTITY, 1,
            command_sequence=1, command=EXACT_TEXT, argv=EXACT_ARGV,
        )
        self.assertEqual(decode_request(encode_request(request)).argv, EXACT_ARGV)

    def test_a_recovery_item_shows_reviewed_words_and_never_a_raw_argv(self):
        shell = _shell(_command(EXACT_TEXT, EXACT_ARGV))
        workspace = reconcile(Snapshot(1, 1, 1.0, (shell,)), "new",
                              lambda _: self.fail("unexpected PID probe"), Path("/"))
        (item,) = workspace.items
        self.assertTrue(item.replay_eligible)
        payload = _item_dict(TermRecallServer._recovery_view(item, Path("/")))
        self.assertNotIn("argv", payload)
        self.assertEqual(payload["replay_argv"], list(EXACT_ARGV))
        view = _item(payload)
        self.assertEqual(view.replay_argv, EXACT_ARGV)

    def test_a_recovery_item_carrying_a_raw_argv_key_is_rejected(self):
        shell = _shell(_command(EXACT_TEXT, EXACT_ARGV))
        workspace = reconcile(Snapshot(1, 1, 1.0, (shell,)), "new",
                              lambda _: self.fail("unexpected PID probe"), Path("/"))
        (item,) = workspace.items
        payload = _item_dict(TermRecallServer._recovery_view(item, Path("/")))
        payload["argv"] = list(EXACT_ARGV)
        with self.assertRaises(ValueError):
            _item(payload)

    def test_a_replay_word_that_cannot_be_shown_is_rejected(self):
        shell = _shell(_command(EXACT_TEXT, EXACT_ARGV))
        workspace = reconcile(Snapshot(1, 1, 1.0, (shell,)), "new",
                              lambda _: self.fail("unexpected PID probe"), Path("/"))
        (item,) = workspace.items
        payload = _item_dict(TermRecallServer._recovery_view(item, Path("/")))
        payload["replay_argv"] = ["printf", "$HOME"]
        with self.assertRaises(ValueError):
            _item(payload)


class ReplayPlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.project = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def _record(self, command: CommandRecord | None, *, shell_kind: str | None = "zsh"):
        shell = _shell(command, shell_kind=shell_kind, cwd=str(self.project))
        return RecoveryRecord(1, "workspace", 1, 1.0,
                              (RecoveryItemRecord(SHELL_ID, shell, "previous_boot"),), (), ())

    def test_reviewed_replay_argv_returns_the_recorded_words(self):
        self.assertEqual(reviewed_replay_argv(_command(EXACT_TEXT, EXACT_ARGV)), EXACT_ARGV)

    def test_durable_workspace_reloads_argv_for_review_and_completion(self):
        record = self._record(_command(EXACT_TEXT, EXACT_ARGV))
        with SnapshotStore(self.project / "state", root_boundary=self.project) as store:
            store.write_recovery(record)
            self.assertEqual(store.load_recovery(), record)
            store.complete_or_discard(record.workspace_id, discard=True)
            self.assertIsNone(store.load_recovery())

    def test_persisted_replayable_disposition_cannot_override_policy(self):
        argv = ("sudo", "ls")
        self.assertIsNone(reviewed_replay_argv(_command(shlex.join(argv), argv)))

    def test_no_argv_means_nothing_to_replay(self):
        self.assertIsNone(reviewed_replay_argv(_command(EXACT_TEXT)))
        self.assertIsNone(reviewed_replay_argv(None))

    def test_a_completed_command_is_never_replayed(self):
        # The model refuses a completed replayable record, so a completed
        # command that still carries words can only be a non-replayable one.
        completed = _command(EXACT_TEXT, EXACT_ARGV, disposition=CommandDisposition.UNSAFE,
                             active=False)
        self.assertFalse(completed.active)
        self.assertIsNone(reviewed_replay_argv(completed))

    def test_a_non_replayable_command_is_never_replayed(self):
        self.assertIsNone(reviewed_replay_argv(
            _command(EXACT_TEXT, EXACT_ARGV, disposition=CommandDisposition.UNSAFE)))

    def test_an_argv_that_no_longer_matches_the_text_is_never_replayed(self):
        self.assertIsNone(reviewed_replay_argv(_command("printf hello", EXACT_ARGV)))

    def test_an_unreviewable_word_is_never_offered_for_replay(self):
        argv = ("printf", "$HOME")
        self.assertIsNone(reviewed_replay_argv(_command("printf '$HOME'", argv)))

    def test_an_agent_tool_resumes_and_never_replays_a_recorded_argv(self):
        argv = ("codex", "resume", "session-id")
        command = _command(shlex.join(argv), argv)
        self.assertEqual(captured_agent_tool(command), "codex")
        self.assertIsNone(reviewed_replay_argv(command))

    def test_a_zsh_item_without_argv_is_not_replay_eligible(self):
        workspace = reconcile(
            Snapshot(1, 1, 1.0, (_shell(_command(EXACT_TEXT), cwd=str(self.project)),)), "new",
            lambda _: self.fail("unexpected PID probe"), Path("/"),
        )
        (item,) = workspace.items
        self.assertFalse(item.replay_eligible)
        self.assertIsNone(item.replay_argv)

    def test_an_approved_replay_runs_exactly_the_recorded_words(self):
        from termrecall.adapters.registry import create_adapter

        record = self._record(_command(EXACT_TEXT, EXACT_ARGV))
        installed = {name: f"/fixture/{name}" for name in ("gnome-terminal", "zsh", "printf")}
        adapter = create_adapter("gnome-terminal", installed.get)
        _, (action,) = build_attempt(record, (SHELL_ID,), frozenset({SHELL_ID}), adapter,
                                     installed.get, home=self.project)
        self.assertEqual(action.level, RestorationLevel.RECONSTRUCTED)
        tokens = list(action.argv[action.argv.index("--") + 1:])
        self.assertEqual(tokens[:3], ["/fixture/zsh", "-f", "-c"])
        self.assertEqual(tokens[5:], [str(self.project), *EXACT_ARGV])

    def test_an_unapproved_item_opens_only_its_directory(self):
        from termrecall.adapters.registry import create_adapter

        record = self._record(_command(EXACT_TEXT, EXACT_ARGV))
        installed = {name: f"/fixture/{name}" for name in ("gnome-terminal", "zsh", "printf")}
        adapter = create_adapter("gnome-terminal", installed.get)
        _, (action,) = build_attempt(record, (SHELL_ID,), frozenset(), adapter,
                                     installed.get, home=self.project)
        self.assertEqual(action.level, RestorationLevel.PARTIAL)
        self.assertEqual(list(action.argv[action.argv.index("--") + 1:]), ["/fixture/zsh", "-i"])

    def test_a_zsh_item_without_argv_falls_back_to_its_directory(self):
        from termrecall.adapters.registry import create_adapter

        record = self._record(_command(EXACT_TEXT))
        installed = {name: f"/fixture/{name}" for name in ("gnome-terminal", "zsh", "printf")}
        adapter = create_adapter("gnome-terminal", installed.get)
        _, (action,) = build_attempt(record, (SHELL_ID,), frozenset({SHELL_ID}), adapter,
                                     installed.get, home=self.project)
        self.assertEqual(action.level, RestorationLevel.PARTIAL)
        self.assertEqual(list(action.argv[action.argv.index("--") + 1:]), ["/fixture/zsh", "-i"])
        self.assertIn("recorded command arguments unavailable", action.warnings)


class ReplayWrapperTests(unittest.TestCase):
    """The wrapper must not capture the replay and must resume a live prompt."""

    def test_the_wrapper_refuses_without_an_interactive_terminal(self):
        self.assertIn("[[ -t 0 && -t 1 ]]", _ZSH_REPLAY)
        self.assertIn("refusing to replay without an interactive terminal", _ZSH_REPLAY)
        self.assertIn("exit 2", _ZSH_REPLAY)

    def test_the_wrapper_runs_without_user_startup_files(self):
        tokens, error = zsh_launch(lambda name: "/fixture/zsh" if name == "zsh" else None,
                                   LaunchItem(SHELL_ID, Path("/project"), None, EXACT_ARGV,
                                              shell_kind="zsh"), EXACT_ARGV)
        self.assertIsNone(error)
        self.assertEqual(tokens[:3], ("/fixture/zsh", "-f", "-c"))

    def test_the_replayed_command_inherits_no_capture_plumbing(self):
        for name in ("TERMRECALL_BRIDGE_FD", "TERMRECALL_BRIDGE_PID", "TERMRECALL_SHELL_ID",
                     "TERMRECALL_COMMAND_SEQUENCE", "TERMRECALL_ACTIVE_COMMAND"):
            self.assertIn(name, _ZSH_REPLAY)

    def test_the_resumed_shell_gets_its_restore_metadata_back(self):
        # Unsetting the restore title/profile outright would lose the captured
        # tab metadata, so the wrapper holds them back and re-exports them.
        self.assertIn("__termrecall_saved_title=${TERMRECALL_RESTORE_TITLE-}", _ZSH_REPLAY)
        self.assertIn("__termrecall_saved_profile=${TERMRECALL_RESTORE_PROFILE-}", _ZSH_REPLAY)
        self.assertIn('export TERMRECALL_RESTORE_TITLE="$__termrecall_saved_title"', _ZSH_REPLAY)
        self.assertIn('export TERMRECALL_RESTORE_PROFILE="$__termrecall_saved_profile"', _ZSH_REPLAY)
        self.assertLess(_ZSH_REPLAY.index("__termrecall_saved_title"),
                        _ZSH_REPLAY.index("unset TERMRECALL_BRIDGE_FD"))
        self.assertLess(_ZSH_REPLAY.index("unset TERMRECALL_BRIDGE_FD"),
                        _ZSH_REPLAY.index('export TERMRECALL_RESTORE_TITLE'))
        self.assertLess(_ZSH_REPLAY.index('export TERMRECALL_RESTORE_PROFILE'),
                        _ZSH_REPLAY.index('exec "$0" -i'))

    def test_a_failing_replay_reports_its_status_and_still_opens_a_prompt(self):
        self.assertIn("termrecall: command exited with status %s", _ZSH_REPLAY)
        self.assertLess(_ZSH_REPLAY.index("command exited with status"),
                        _ZSH_REPLAY.index('exec "$0" -i'))

    def test_a_replay_resumes_an_interactive_shell(self):
        self.assertTrue(_ZSH_REPLAY.endswith('exec "$0" -i'))

    def test_arguments_that_cannot_be_launched_are_refused(self):
        item = LaunchItem(SHELL_ID, Path("/project"), None, EXACT_ARGV, shell_kind="zsh")
        for command in (("", "hello"), ("printf", "hel\x01lo"), ("printf", "a\nb")):
            with self.subTest(command=command):
                tokens, error = zsh_launch(lambda name: "/fixture/zsh", item, command)
                self.assertEqual(tokens, ())
                self.assertEqual(error, "command arguments unavailable")

    def test_a_missing_zsh_is_reported(self):
        tokens, error = zsh_launch(lambda name: None,
                                   LaunchItem(SHELL_ID, Path("/project"), None, EXACT_ARGV,
                                              shell_kind="zsh"), EXACT_ARGV)
        self.assertEqual(tokens, ())
        self.assertEqual(error, "recorded Zsh shell unavailable")

    def test_a_directory_only_restore_still_opens_the_shell(self):
        tokens, error = zsh_launch(lambda name: "/fixture/zsh",
                                   LaunchItem(SHELL_ID, Path("/project"), None, None,
                                              shell_kind="zsh"), ())
        self.assertIsNone(error)
        self.assertEqual(tokens, ("/fixture/zsh", "-i"))

    def test_the_empty_argument_prefix_round_trips(self):
        tokens, error = zsh_launch(lambda name: "/fixture/zsh",
                                   LaunchItem(SHELL_ID, Path("/project"), None, EXACT_ARGV,
                                              shell_kind="zsh"), EXACT_ARGV, prefix_empty=True)
        self.assertIsNone(error)
        self.assertIn("args+=(\"${arg:1}\")", tokens[3])
        self.assertEqual(tokens[4], "/fixture/zsh")
        self.assertEqual(tokens[5:], ("x/project", "xprintf", "xhello", "x", "xtwo words"))


if __name__ == "__main__":
    unittest.main()

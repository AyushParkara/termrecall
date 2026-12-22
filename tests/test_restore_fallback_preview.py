# SPDX-License-Identifier: GPL-3.0-or-later

import asyncio
import json
import os
import stat
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock, Mock, call, patch

from termrecall.adapters.registry import create_adapter
from termrecall.classifier import classify_command
from termrecall.client import ServiceClient
from termrecall.model import (
    CodexBinding,
    OmpBinding,
    Outcome,
    OutcomeKind,
    PiBinding,
    ProcessIdentity,
    RecoveryItemRecord,
    RecoveryRecord,
    RestoreAttempt,
    ShellRecord,
    Snapshot,
)
from termrecall.protocol import (
    ERROR_MESSAGES,
    FALLBACK_DIRECTORY_WARNING,
    MAX_ID_CHARS,
    MAX_MESSAGE_BYTES,
    MAX_PATH_CHARS,
    MAX_RESPONSE_BYTES,
    ErrorCode,
    ErrorResponse,
    ProtocolError,
    RestoreExecuteRequest,
    RestoreFallbackAction,
    RestoreFallbackConversation,
    RestoreFallbackPreviewRequest,
    RestoreFallbackPreviewResponse,
    RestoreListRequest,
    RestoreOptionsRequest,
    RestoreRetryRequest,
    decode_request,
    decode_response,
    encode_request,
    encode_response,
)
from termrecall.server import PeerCredentials, TermRecallServer
from termrecall.recovery import build_attempt
from termrecall.state import EngineState
from termrecall.store import SnapshotStore


def frame(payload):
    return json.dumps(payload).encode() + b"\n"


class RestoreFallbackPreviewCodecTests(unittest.TestCase):
    def setUp(self):
        self.request = RestoreFallbackPreviewRequest("workspace", "item", "gnome-terminal", RestoreFallbackAction.RESUME_BOUND)
        self.response = RestoreFallbackPreviewResponse(
            "workspace", "item", "kitty", "gnome-terminal", self.request.action,
            "/project", None, RestoreFallbackConversation("omp", "saved-session"),
        )

    def test_schema_v1_round_trips_both_actions_and_fixed_errors(self):
        directory = RestoreFallbackAction.DIRECTORY_ONLY
        for request in (self.request, replace(self.request, action=directory)):
            raw = encode_request(request)
            self.assertEqual(json.loads(raw)["schema_version"], 1)
            self.assertEqual(decode_request(raw), request)
        for response in (self.response, replace(self.response, action=directory,
                                                 directory_warning=FALLBACK_DIRECTORY_WARNING, conversation=None)):
            raw = encode_response(response)
            self.assertEqual(json.loads(raw)["schema_version"], 1)
            self.assertEqual(decode_response(raw), response)
        for code in (ErrorCode.FALLBACK_PREVIEW_UNAVAILABLE, ErrorCode.ADAPTER_UNAVAILABLE,
                     ErrorCode.WORKSPACE_MISMATCH, ErrorCode.UNKNOWN_ITEM, ErrorCode.PERSISTENCE_FAILED):
            response = ErrorResponse(ProtocolError(code, ERROR_MESSAGES[code]))
            self.assertEqual(decode_response(encode_response(response)), response)

    def test_rejects_extra_duplicate_and_invalid_request_fields(self):
        raw = encode_request(self.request)
        payload = json.loads(raw)
        for field in ("attempt_id", "resume_choices", "approved_item_ids", "approval", "ticket",
                      "cwd", "path", "executable", "command", "argv", "session_id"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                decode_request(frame(payload | {field: None}))
        for changes in ({"target_adapter": "/bin/kitty"}, {"target_adapter": ""}, {"action": "execute"},
                        {"item_id": "x" * (MAX_ID_CHARS + 1)}, {"workspace_id": None}, {"schema_version": 2}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                decode_request(frame(payload | changes))
        with self.assertRaises(ValueError):
            decode_request(raw.replace(b'"item_id":"item"', b'"item_id":"item","item_id":"second"'))
        with self.assertRaises(ValueError):
            decode_request(b" " * MAX_MESSAGE_BYTES + raw)

    def test_rejects_invalid_preview_response_shapes(self):
        raw = encode_response(self.response)
        payload = json.loads(raw)
        for changes in ({"action": "directory_only"}, {"conversation": None}, {"ok": False},
                        {"directory_warning": FALLBACK_DIRECTORY_WARNING}, {"effective_cwd": "relative"},
                        {"effective_cwd": "/" + "x" * MAX_PATH_CHARS}, {"target_adapter": "kitty"},
                        {"conversation": {"tool": "other", "session_id": "saved"}},
                        {"conversation": {"tool": "omp", "session_id": "/private/transcript"}},
                        {"conversation": {"tool": "omp", "session_id": "saved", "session_file": "/private"}},
                        {"action": "directory_only", "conversation": None, "directory_warning": "unsafe text"},
                        {"ticket": "not-a-ticket"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                decode_response(frame(payload | changes))
        with self.assertRaises(ValueError):
            decode_response(raw.replace(b'"tool":"omp"', b'"tool":"omp","tool":"pi"'))
        with self.assertRaises(ValueError):
            decode_response(b" " * MAX_RESPONSE_BYTES + raw)

    def test_legacy_restore_requests_do_not_accept_preview_fields(self):
        for request in (RestoreListRequest(), RestoreOptionsRequest("workspace", "item"),
                        RestoreExecuteRequest("workspace", ("item",), ()), RestoreRetryRequest("workspace", "attempt", ())):
            raw = encode_request(request)
            self.assertEqual(decode_request(raw), request)
            for field in ("action", "target_adapter"):
                with self.subTest(request=request, field=field), self.assertRaises(ValueError):
                    decode_request(frame(json.loads(raw) | {field: "kitty"}))


class RestoreFallbackPreviewServiceTests(unittest.TestCase):
    def setUp(self):
        # Keep isolated fixtures; do not delete files during these tests.
        self.home = Path(tempfile.mkdtemp(prefix="termrecall-fallback-test-"))
        self.cwd = self.home / "project"
        self.cwd.mkdir()
        self.session_id = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
        self.transcript = self.home / ".omp/profiles/work/agent/sessions/project/work.jsonl"
        self.transcript.parent.mkdir(parents=True)
        self.header = {"type": "session", "version": 3, "id": self.session_id, "cwd": str(self.cwd)}
        self.transcript.write_bytes(b'{"type":"title"}\n' + frame(self.header))
        self.shell = ShellRecord(
            "shell-omp-fixture-work", ProcessIdentity("old", 41, 42), "kitty", str(self.cwd), 1,
            classify_command("omp --profile work", 3).record, None,
            omp_binding=OmpBinding(self.session_id, str(self.transcript)),
        )
        self.record = RecoveryRecord(1, "workspace", 1, 42., (
            RecoveryItemRecord("item", self.shell, "previous_boot"),
            RecoveryItemRecord("sibling", replace(self.shell, shell_id="shell-sibling", adapter="ghostty"), "previous_boot"),
        ), (), ())
        self.store = self.enterContext(SnapshotStore(self.home / "state"))
        self.installed = {name: f"/fake-bin/{name}" for name in ("gnome-terminal", "ghostty", "omp")}
        self.which = Mock(side_effect=self.installed.get)
        self.adapter = Mock(name="fake adapter", **{
            f"{method}.side_effect": self.fail for method in ("detect", "capabilities", "plan", "execute")
        })
        self.server = TermRecallServer(
            self.home / "unused.sock", os.getuid(), EngineState(Snapshot(1, 1, 42., (self.shell,)), {}, 1),
            Mock(), self.store, current_boot_id="new", home=self.home, adapter=self.adapter,
            process_probe=self.fail, discover_shells=lambda *_: self.fail("live discovery"),
            restore_adapter_factory=self.fail, fallback_executable_resolver=self.which,
        )
        for name in ("reconcile", "resume_catalog", "foreground_descendant_matches"):
            self.enterContext(patch(f"termrecall.server.{name}", side_effect=self.fail))
        self.enterContext(patch("termrecall.adapters.registry.detect_adapter", side_effect=self.fail))
        self.enterContext(patch("subprocess.Popen", side_effect=self.fail))

    def _preview(self, action=RestoreFallbackAction.RESUME_BOUND, **changes):
        self.which.reset_mock()
        request = replace(RestoreFallbackPreviewRequest("workspace", "item", "gnome-terminal", action), **changes)

        async def exchange():
            reader = asyncio.StreamReader()
            reader.feed_data(encode_request(request))
            reader.feed_eof()
            writer = Mock(drain=AsyncMock(), wait_closed=AsyncMock())
            await self.server.handle_connection(reader, writer)
            writer.write.assert_called_once()
            return decode_response(writer.write.call_args.args[0])

        with (
            patch("termrecall.server.get_peer_credentials", return_value=PeerCredentials(42, os.getuid(), os.getgid())),
            patch.multiple(self.store, **{
                name: Mock(side_effect=self.fail) for name in (
                    "load_recovery", "load_latest", "unresolved_snapshot", "write", "write_recovery",
                    "begin_attempt", "commit_outcomes", "complete_or_discard", "_atomic_json_write",
                )
            }),
        ):
            response = asyncio.run(exchange())
        self.adapter.assert_not_called()
        self.assertEqual(self.adapter.mock_calls, [])
        return response

    def _assert_error(self, code, response):
        self.assertEqual(response, ErrorResponse(ProtocolError(code, ERROR_MESSAGES[code])))

    def test_real_service_socket_and_private_state_under_restrictive_umask(self):
        async def exchange():
            # Keep the socket's parent private and test creation with no owner permission bits allowed by umask.
            self.server.socket_path = self.home / "runtime" / "service.sock"
            self.server.checkpoints.status = Mock(dirty_generation=0, durable_generation=0)
            old_umask = os.umask(0o777)
            try:
                with SnapshotStore(self.home / "strict-state") as store:
                    self.assertEqual(stat.S_IMODE(store.state_dir.stat().st_mode), 0o700)
                await self.server.start()
            finally:
                os.umask(old_umask)
            try:
                self.assertEqual(stat.S_IMODE(self.server.socket_path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(self.server.socket_path.parent.stat().st_mode), 0o700)
                request = RestoreFallbackPreviewRequest(
                    "workspace", "item", "gnome-terminal", RestoreFallbackAction.DIRECTORY_ONLY,
                )
                response = await asyncio.to_thread(ServiceClient(self.server.socket_path).request, request)
                self.assertEqual(response.effective_cwd, str(self.cwd))
                self.assertIsNone(response.conversation)
            finally:
                await self.server.close()
            self.assertFalse(self.server.socket_path.exists())

        self.store.write_recovery(self.record)
        asyncio.run(exchange())

    def test_directory_only_checks_just_recorded_and_requested_launchers(self):
        self.store.write_recovery(self.record)
        directory = RestoreFallbackAction.DIRECTORY_ONLY
        with patch("termrecall.server.bound_agent_argv", side_effect=self.fail):
            self.assertEqual(self._preview(directory), RestoreFallbackPreviewResponse(
                "workspace", "item", "kitty", "gnome-terminal", directory, str(self.cwd), None, None,
            ))
            self.assertEqual(self.which.call_args_list, [call("kitty"), call("gnome-terminal")])
            self.installed["kitty"] = "/fake-bin/kitty"
            self._assert_error(ErrorCode.FALLBACK_PREVIEW_UNAVAILABLE, self._preview(directory))
            self.which.assert_called_once_with("kitty")

    def test_exact_bound_omp_never_replaced_with_a_different_conversation(self):
        self.store.write_recovery(self.record)
        self.assertEqual(self._preview(), RestoreFallbackPreviewResponse(
            "workspace", "item", "kitty", "gnome-terminal", RestoreFallbackAction.RESUME_BOUND,
            str(self.cwd), None, RestoreFallbackConversation("omp", self.session_id),
        ))
        self.assertEqual(self.which.call_args_list, [call("kitty"), call("gnome-terminal"), call("omp")])
        self.installed["omp"] = None
        self._assert_error(ErrorCode.FALLBACK_PREVIEW_UNAVAILABLE, self._preview())
        self.installed["omp"] = "/fake-bin/omp"
        other_id = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
        self.transcript.with_name("alternate.jsonl").write_bytes(frame(self.header | {"id": other_id}))
        self.transcript.rename(self.home / "moved-exact.jsonl")
        self._assert_error(ErrorCode.FALLBACK_PREVIEW_UNAVAILABLE, self._preview())
        self.assertEqual(self.which.call_args_list, [call("kitty"), call("gnome-terminal")])

    def test_missing_cwd_requires_separately_requested_directory_only(self):
        missing = self.cwd / "missing"
        item = replace(self.record.items[0], shell=replace(self.shell, cwd=str(missing)))
        self.store.write_recovery(replace(self.record, items=(item,)))
        with patch("termrecall.server.bound_agent_argv", side_effect=self.fail):
            self._assert_error(ErrorCode.FALLBACK_PREVIEW_UNAVAILABLE, self._preview())
            response = self._preview(RestoreFallbackAction.DIRECTORY_ONLY)
            self.assertEqual((response.effective_cwd, response.directory_warning, response.conversation),
                             (str(self.cwd), FALLBACK_DIRECTORY_WARNING, None))
            self.assertEqual(self.which.call_args_list, [call("kitty"), call("gnome-terminal")])

    def test_invalid_unavailable_and_non_native_targets_are_not_substituted(self):
        self.store.write_recovery(self.record)
        for target in ("kitty", "unregistered"):
            self._assert_error(ErrorCode.FALLBACK_PREVIEW_UNAVAILABLE, self._preview(target_adapter=target))
            self.which.assert_not_called()
        self._assert_error(ErrorCode.ADAPTER_UNAVAILABLE, self._preview(target_adapter="konsole"))
        self.assertEqual(self.which.call_args_list, [call("kitty"), call("konsole")])
        self._assert_error(ErrorCode.FALLBACK_PREVIEW_UNAVAILABLE, self._preview(target_adapter="ghostty"))
        self.assertEqual(self.which.call_args_list, [call("kitty"), call("ghostty")])
        response = self._preview(RestoreFallbackAction.DIRECTORY_ONLY, target_adapter="ghostty")
        self.assertEqual(response.target_adapter, "ghostty")
        self.assertEqual(self.which.call_args_list, [call("kitty"), call("ghostty")])

    def test_relocated_codex_needs_the_agent_executable_not_just_env(self):
        codex_home = self.home / "relocated-codex"
        transcript = codex_home / "sessions" / f"rollout-{self.session_id}.jsonl"
        transcript.parent.mkdir(parents=True)
        transcript.write_bytes(frame({"type": "session_meta", "payload": {"id": self.session_id, "cwd": str(self.cwd)}}))
        shell = replace(self.shell, command=classify_command("codex", 3).record, omp_binding=None,
                        codex_binding=CodexBinding(self.session_id, str(transcript)))
        self.store.write_recovery(replace(self.record, items=(replace(self.record.items[0], shell=shell),)))
        self.installed["env"] = "/fake-bin/env"
        with patch.dict(os.environ, {"HOME": str(self.home), "CODEX_HOME": str(codex_home)}):
            self._assert_error(ErrorCode.FALLBACK_PREVIEW_UNAVAILABLE, self._preview())
            self.assertIn(call("codex"), self.which.call_args_list)
            self.installed["kitty"] = "/fake-bin/kitty"
            _, actions = build_attempt(
                self.store.read_recovery(), ("item",), {"item"}, create_adapter("kitty", self.which),
                executable_resolver=self.which, home=self.home,
            )
            self.assertEqual(len(actions), 1)
            self.assertEqual(actions[0].argv, ())
            self.assertEqual(actions[0].warnings, ("selected conversation unavailable",))
            self.installed["kitty"] = None
            self.installed["codex"] = "/fake-bin/codex"
            self.assertEqual(self._preview().conversation, RestoreFallbackConversation("codex", self.session_id))
            self.assertIn(call("env"), self.which.call_args_list)

    def test_exact_bound_pi_and_recorded_source_eligibility(self):
        transcript = self.home / ".pi/agent/sessions/project/exact.jsonl"
        transcript.parent.mkdir(parents=True)
        transcript.write_bytes(frame(self.header))
        shell = replace(self.shell, command=classify_command("pi", 3).record, omp_binding=None,
                        adapter="gnome-terminal", pi_binding=PiBinding(self.session_id, str(transcript)))
        item = replace(self.record.items[0], shell=shell)
        sibling = replace(self.record.items[1], shell=replace(shell, shell_id="shell-pi-sibling", adapter="ghostty"))
        self.store.write_recovery(replace(self.record, items=(item, sibling)))
        self.installed.update({"gnome-terminal": None, "ghostty": None, "pi": "/fake-bin/pi", "kitty": "/fake-bin/kitty"})
        with patch.dict(os.environ, {"HOME": str(self.home)}, clear=True):
            self.assertEqual(self._preview(target_adapter="kitty").conversation,
                             RestoreFallbackConversation("pi", self.session_id))
            self._assert_error(ErrorCode.FALLBACK_PREVIEW_UNAVAILABLE,
                               self._preview(target_adapter="kitty", item_id="sibling"))
            self.assertEqual(self.which.call_args_list, [call("ghostty"), call("kitty")])

    def test_absent_wrong_unknown_and_completed_items(self):
        self._assert_error(ErrorCode.WORKSPACE_MISMATCH, self._preview())
        self.assertFalse((self.store.state_dir / "recovery.json").exists())
        attempt = RestoreAttempt("attempt", "workspace", ("item",), (), (Outcome("item", OutcomeKind.SUCCESS, "restored"),))
        self.store.write_recovery(replace(self.record, attempts=(attempt,), completed_item_ids=("item",)))
        self._assert_error(ErrorCode.WORKSPACE_MISMATCH, self._preview(workspace_id="other"))
        self._assert_error(ErrorCode.UNKNOWN_ITEM, self._preview(item_id="unknown"))
        self._assert_error(ErrorCode.UNKNOWN_ITEM, self._preview())
        self.which.assert_not_called()

    def test_store_errors_use_fixed_message(self):
        with patch.object(self.store, "read_recovery", side_effect=OSError("private details")):
            self._assert_error(ErrorCode.PERSISTENCE_FAILED, self._preview())
        self.which.assert_not_called()

    def test_tombstones_do_not_clean_up_persisted_files(self):
        for name, disposition in (("recovery-discard.json", "discarded"), ("recovery-completion.json", "completed")):
            with self.subTest(disposition=disposition):
                # Seed after initialization; exercise each tombstone independently.
                state_dir = self.home / disposition
                with SnapshotStore(state_dir) as store:
                    store.write_recovery(self.record)
                    tombstone = state_dir / name
                    tombstone.write_bytes(frame({"schema_version": 1, "workspace_id": "workspace",
                                                 "disposition": disposition, "timestamp": 42.}))
                    tombstone.chmod(0o600)

                    def contents():
                        return {path.name: path.read_bytes() for path in state_dir.iterdir()}

                    before = contents()
                    for name_in_store in before:
                        path = state_dir / name_in_store
                        os.utime(path, ns=(0, path.stat().st_mtime_ns))

                    def timestamps():
                        result = {}
                        for path in state_dir.iterdir():
                            st = path.stat()
                            result[path.name] = st.st_atime_ns, st.st_mtime_ns, st.st_ctime_ns
                        return result

                    times = timestamps()
                    with patch.object(self, "store", store), patch.object(self.server, "store", store):
                        self._assert_error(ErrorCode.WORKSPACE_MISMATCH, self._preview())
                    self.assertEqual(timestamps(), times)
                    self.assertEqual(contents(), before)
                    self.which.assert_not_called()

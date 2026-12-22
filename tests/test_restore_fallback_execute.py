# SPDX-License-Identifier: GPL-3.0-or-later

import asyncio
import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from termrecall.adapters.registry import create_adapter
from termrecall.classifier import classify_command
from termrecall.model import (
    OmpBinding, Outcome, OutcomeKind, ProcessIdentity, RecoveryItemRecord, RecoveryRecord, RestoreAttempt,
    ShellRecord, Snapshot,
)
from termrecall.protocol import (
    ErrorCode, RestoreFallbackAction, RestoreFallbackExecuteRequest, RestoreFallbackPreviewRequest,
    RestoreFallbackPreviewResponse, RestoreListRequest, RestoreRetryRequest, decode_request, decode_response,
    encode_request, encode_response,
)
from termrecall.server import TermRecallServer
from termrecall.state import EngineState
from termrecall.store import SnapshotStore


class RestoreFallbackExecuteTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="termrecall-fallback-launch-"))
        self.cwd = self.home / "project"
        self.cwd.mkdir()
        shell = ShellRecord(
            "shell-fallback-fixture", ProcessIdentity("old", 41, 42), "kitty", str(self.cwd), 1,
            classify_command("echo captured", 3).record, None,
        )
        self.record = RecoveryRecord(1, "workspace", 1, 42., (
            RecoveryItemRecord("item", shell, "previous_boot"),
            RecoveryItemRecord("sibling", replace(shell, shell_id="shell-fallback-sibling"), "previous_boot"),
        ), (), ())
        self.store = self.enterContext(SnapshotStore(self.home / "state"))
        self.store.write_recovery(self.record)
        self.installed = {"gnome-terminal": "/fixture/gnome-terminal", "omp": "/fixture/omp"}
        self.adapter = create_adapter("gnome-terminal", self.installed.get)
        self.execute = self.enterContext(patch.object(self.adapter, "execute", side_effect=self.execute_success))
        self.factory = Mock(return_value=self.adapter)
        self.server = TermRecallServer(
            self.home / "unused.sock", os.getuid(), EngineState(Snapshot(1, 1, 42., (shell,)), {}, 1),
            Mock(), self.store, current_boot_id="new", home=self.home,
            restore_adapter_factory=self.factory, fallback_executable_resolver=self.installed.get,
        )

    def execute_success(self, actions, attempt_id):
        staged = self.store.read_recovery().attempts[-1]
        self.assertEqual(staged.attempt_id, attempt_id)
        self.assertTrue(staged.pending)
        self.assertTrue(staged.fallback)
        self.assertEqual(staged.outcomes[0].kind, OutcomeKind.UNCERTAIN)
        self.assertEqual(tuple(actions[0].item_ids), ("item",))
        return (Outcome("item", OutcomeKind.SUCCESS, "restored"),)

    def preview(self, *, retry_attempt_id=None, action=RestoreFallbackAction.DIRECTORY_ONLY):
        request = RestoreFallbackPreviewRequest("workspace", "item", "gnome-terminal", action, retry_attempt_id)
        response = self.server._restore_fallback_preview(decode_request(encode_request(request)))
        self.assertIsInstance(response, RestoreFallbackPreviewResponse)
        return response

    def dispatch(self, request):
        request = decode_request(encode_request(request))
        return asyncio.run(self.server._dispatch_workspace_operation(request))

    def test_concurrent_replay_opens_one_directory_without_captured_command(self):
        request = RestoreFallbackExecuteRequest(self.preview())

        async def duplicate():
            return await asyncio.gather(
                self.server._dispatch_workspace_operation(request),
                self.server._dispatch_workspace_operation(request),
            )

        first, second = asyncio.run(duplicate())
        self.assertEqual(first.outcomes[0].kind, OutcomeKind.SUCCESS)
        self.assertEqual(second.error.code, ErrorCode.ATTEMPT_MISMATCH)
        self.execute.assert_called_once()
        self.factory.assert_called_once_with("gnome-terminal")
        argv = self.execute.call_args.args[0][0].argv
        self.assertEqual(argv[-2:], ("--working-directory", str(self.cwd)))
        self.assertEqual(self.store.read_recovery().completed_item_ids, ("item",))
        listed = asyncio.run(self.server._restore_list(RestoreListRequest()))
        self.assertEqual([item.item_id for item in listed.items], ["sibling"])

    def test_changed_directory_or_launcher_rejects_reviewed_preview(self):
        preview = self.preview()
        self.cwd.rename(self.home / "moved-project")
        response = self.dispatch(RestoreFallbackExecuteRequest(preview))
        self.assertEqual(response.error.code, ErrorCode.FALLBACK_PREVIEW_CHANGED)
        self.factory.assert_not_called()
        reviewed = self.preview()
        self.installed["kitty"] = "/fixture/kitty"
        response = self.dispatch(RestoreFallbackExecuteRequest(reviewed))
        self.assertEqual(response.error.code, ErrorCode.FALLBACK_PREVIEW_CHANGED)
        self.execute.assert_not_called()
        self.assertEqual(self.store.read_recovery().attempts, ())

    def test_staging_failure_never_launches(self):
        preview = self.preview()
        with patch.object(self.store, "begin_attempt", side_effect=OSError):
            response = self.dispatch(RestoreFallbackExecuteRequest(preview))
        self.assertEqual(response.error.code, ErrorCode.PERSISTENCE_FAILED)
        self.execute.assert_not_called()

    def test_post_staging_change_persists_skip_and_requires_new_review(self):
        preview = self.preview()
        begin = self.store.begin_attempt

        def stage_then_change(*args, **kwargs):
            begin(*args, **kwargs)
            self.cwd.rename(self.home / "moved-project")

        with patch.object(self.store, "begin_attempt", side_effect=stage_then_change):
            result = self.dispatch(RestoreFallbackExecuteRequest(preview))
        self.assertEqual(result.outcomes[0].kind, OutcomeKind.SKIP)
        self.execute.assert_not_called()
        retry = self.preview(retry_attempt_id=result.attempt_id)
        self.assertEqual(retry.effective_cwd, str(self.home))
        result = self.dispatch(RestoreFallbackExecuteRequest(retry))
        self.assertEqual(result.outcomes[0].kind, OutcomeKind.WARNING)

    def test_uncertain_launch_requires_retry_preview_and_distinct_consent(self):
        preview = self.preview()
        self.execute.side_effect = OSError("launcher result lost")
        result = self.dispatch(RestoreFallbackExecuteRequest(preview))
        self.assertEqual(result.outcomes[0].kind, OutcomeKind.UNCERTAIN)
        attempt = self.store.read_recovery().attempts[-1]
        self.assertTrue(attempt.fallback)
        self.assertFalse(attempt.pending)

        wrong_flow = self.dispatch(RestoreRetryRequest("workspace", attempt.attempt_id, ("item",), confirm_uncertain=True))
        self.assertEqual(wrong_flow.error.code, ErrorCode.ATTEMPT_MISMATCH)
        self.assertEqual(self.dispatch(RestoreFallbackExecuteRequest(preview, True)).error.code, ErrorCode.CONFIRM_UNCERTAIN)
        retry = self.preview(retry_attempt_id=attempt.attempt_id)
        self.assertEqual(self.dispatch(RestoreFallbackExecuteRequest(retry)).error.code, ErrorCode.CONFIRM_UNCERTAIN)
        self.execute.assert_called_once()

        self.execute.side_effect = self.execute_success
        reopened = self.dispatch(RestoreFallbackExecuteRequest(retry, True))
        self.assertNotEqual(reopened.attempt_id, attempt.attempt_id)
        self.assertEqual(reopened.outcomes[0].kind, OutcomeKind.SUCCESS)
        self.assertEqual(self.execute.call_count, 2)

    def test_failed_commit_leaves_durable_uncertainty_and_blocks_old_approval(self):
        request = RestoreFallbackExecuteRequest(self.preview())
        with patch.object(self.store, "commit_outcomes", side_effect=OSError):
            self.assertEqual(self.dispatch(request).error.code, ErrorCode.PERSISTENCE_FAILED)
        self.assertTrue(self.store.read_recovery().attempts[-1].pending)
        self.assertEqual(self.dispatch(request).error.code, ErrorCode.CONFIRM_UNCERTAIN)
        self.execute.assert_called_once()
        listed = decode_response(encode_response(asyncio.run(self.server._restore_list(RestoreListRequest()))))
        item, sibling = listed.items
        self.assertEqual(item.fallback_retry_attempt_id, self.store.read_recovery().attempts[-1].attempt_id)
        self.assertEqual(item.fallback_retry_attempt_id, item.uncertain_attempt_id)
        self.assertIsNone(sibling.fallback_retry_attempt_id)

    def test_list_exposes_only_latest_retryable_alternate_attempt(self):
        def listed():
            return asyncio.run(self.server._restore_list(RestoreListRequest()))

        old_wire = encode_response(listed())
        self.assertNotIn(b"fallback_retry_attempt_id", old_wire)
        self.assertIsNone(decode_response(old_wire).items[0].fallback_retry_attempt_id)

        self.execute.side_effect = None
        self.execute.return_value = (Outcome("item", OutcomeKind.FAILURE, "launch rejected"),)
        failed = self.dispatch(RestoreFallbackExecuteRequest(self.preview()))
        item, sibling = decode_response(encode_response(listed())).items
        self.assertEqual(item.fallback_retry_attempt_id, failed.attempt_id)
        self.assertFalse(item.launch_uncertain)
        self.assertIsNone(sibling.fallback_retry_attempt_id)

        latest = RestoreAttempt("ordinary-attempt", "workspace", ("item",), ("item",),
                                (Outcome("item", OutcomeKind.UNCERTAIN, "unknown"),))
        record = self.store.read_recovery()
        self.store._update_recovery(replace(record, attempts=(*record.attempts, latest)),
                                    expected_workspace_id="workspace", expected_generation=1)
        item, _ = listed().items
        self.assertIsNone(item.fallback_retry_attempt_id)
        self.assertEqual(item.uncertain_attempt_id, latest.attempt_id)
        stale = self.server._restore_fallback_preview(RestoreFallbackPreviewRequest(
            "workspace", "item", "gnome-terminal", RestoreFallbackAction.DIRECTORY_ONLY, failed.attempt_id,
        ))
        self.assertEqual(stale.error.code, ErrorCode.ATTEMPT_MISMATCH)
        self.assertEqual(self.execute.call_count, 1)

    def test_bound_execution_uses_validated_exact_native_argv(self):
        session_id = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
        transcript = self.home / ".omp/profiles/work/agent/sessions/project/work.jsonl"
        transcript.parent.mkdir(parents=True)
        transcript.write_text(json.dumps({"type": "session", "version": 3, "id": session_id, "cwd": str(self.cwd)}) + "\n")
        item, sibling = self.record.items
        bound = replace(item.shell, command=classify_command("omp --profile work", 3).record,
                        omp_binding=OmpBinding(session_id, str(transcript)))
        self.store._update_recovery(replace(self.record, items=(replace(item, shell=bound), sibling)),
                                    expected_workspace_id="workspace", expected_generation=1)
        preview = self.preview(action=RestoreFallbackAction.RESUME_BOUND)
        with patch.object(self.adapter, "plan", wraps=self.adapter.plan) as plan:
            result = self.dispatch(RestoreFallbackExecuteRequest(preview))
        self.assertEqual(result.outcomes[0].kind, OutcomeKind.SUCCESS)
        launch_item = plan.call_args.args[0][0]
        self.assertIsNone(launch_item.approved_command)
        self.assertEqual(launch_item.native_argv, ("omp", "--profile", "work", "--resume", str(transcript)))

    def test_execute_wire_rejects_unreviewed_argv_and_nonboolean_consent(self):
        request = RestoreFallbackExecuteRequest(self.preview())
        payload = json.loads(encode_request(request))
        for changed in (
            {**payload, "confirm_uncertain": 1},
            {**payload, "reviewed_preview": {**payload["reviewed_preview"], "argv": ["echo", "bypass"]}},
        ):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                decode_request(json.dumps(changed).encode() + b"\n")

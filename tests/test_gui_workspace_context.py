# SPDX-License-Identifier: GPL-3.0-or-later
"""Workspace context contract tests; no GTK/display, service, or terminal access.

The small widget doubles exercise Picker's real constructor and handlers, not GTK
layout/rendering. Native-desktop and terminal-launch acceptance remain separate.
"""
from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from termrecall import gui
from termrecall.client import ServiceUnavailable
from termrecall.gui_capture import CaptureController
from termrecall.agent_inventory import AgentInstance, OriginEvidence, TerminalAttachment
from termrecall.agent_snapshot import AgentSnapshot
from termrecall.model import OutcomeKind, RestorationLevel
from termrecall.protocol import (
    OutcomeView,
    RecoveryItemView,
    RestoreFallbackAction,
    RestoreFallbackConversation,
    RestoreFallbackExecuteRequest,
    RestoreFallbackPreviewRequest,
    RestoreFallbackPreviewResponse,
    RestoreListResponse,
    RestoreResultResponse,
)
from termrecall.tty_inventory import TTYForegroundMember, TTYSession


def workspace(*items, identity="captured-workspace"):
    return RestoreListResponse(identity if items else None, items, (),
                               captured_at="2026-01-01T02:00:00+00:00")


def recovery_item(identity="captured-tab", directory="/captured/project"):
    return RecoveryItemView(identity, "captured-shell", "Captured tab",
                            RestorationLevel.PARTIAL, directory, None, None, False,
                            agent_tool="pi", bound_session_id="saved-conversation")


def observation():
    # Same tool as a recoverable row, but explicitly unrelated old process IDs.
    return AgentSnapshot("previous-boot", datetime(2026, 1, 2, 3, 4, tzinfo=timezone.utc),
                         (AgentInstance(812, 991, "pi", OriginEvidence(terminal="kitty"),
                                        TerminalAttachment.FOREGROUND),),
                         (TTYSession(900, 34816, 901,
                                     (TTYForegroundMember(902, 992, "editor"),)),))


class WorkspaceContextLoaderTests(unittest.TestCase):
    def setUp(self):
        self.capture = Mock()
        self.factory = Mock(return_value=self.capture)
        self.saved = workspace(recovery_item())
        self.seen = observation()
        self.capture.workspace.return_value = self.saved
        self.read_previous = Mock(return_value=self.seen)
        self.scans = ExitStack()
        self.addCleanup(self.scans.close)
        for target in (
            "termrecall.agent_snapshot.live_agent_instances",
            "termrecall.agent_snapshot.live_tty_sessions",
            "termrecall.tty_inventory.live_tty_sessions",
            "termrecall.live_jobs.live_terminal_jobs",
        ):
            self.scans.enter_context(patch(target, side_effect=AssertionError("Unexpected live scan")))

    def load(self):
        return gui._load_workspace_context(self.factory, self.read_previous)

    def assert_read_once(self):
        self.factory.assert_called_once_with()
        self.capture.workspace.assert_called_once_with()
        self.read_previous.assert_called_once_with()

    def test_reads_both_once_and_preserves_original_response_objects(self):
        context = self.load()
        self.assertIs(context.workspace, self.saved)
        self.assertIs(context.observation, self.seen)
        self.assertIsNone(context.workspace_error)
        self.assertIsNone(context.observation_error)
        self.assert_read_once()

    def test_workspace_failure_preserves_observation_and_next_load_recovers(self):
        self.capture.workspace.side_effect = [OSError("workspace read failed"), self.saved]
        first = self.load()
        self.assertIsNone(first.workspace)
        self.assertIn("workspace read failed", str(first.workspace_error))
        self.assertIs(first.observation, self.seen)
        self.assertIsNone(first.observation_error)
        self.assert_read_once()
        second = self.load()
        self.assertIs(second.workspace, self.saved)
        self.assertIsNone(second.workspace_error)
        self.assertEqual(self.read_previous.call_count, 2)
        self.assertEqual(self.capture.workspace.call_count, 2)

    def test_factory_failure_still_reads_observation_once(self):
        self.factory.side_effect = RuntimeError("service unavailable")
        context = self.load()
        self.assertIsNone(context.workspace)
        self.assertIn("service unavailable", str(context.workspace_error))
        self.assertIs(context.observation, self.seen)
        self.assertIsNone(context.observation_error)
        self.factory.assert_called_once_with()
        self.capture.workspace.assert_not_called()
        self.read_previous.assert_called_once_with()

    def test_observation_failure_preserves_workspace_and_next_load_recovers(self):
        self.read_previous.side_effect = [ValueError("invalid observation"), self.seen]
        first = self.load()
        self.assertIs(first.workspace, self.saved)
        self.assertIsNone(first.workspace_error)
        self.assertIsNone(first.observation)
        self.assertIn("invalid observation", str(first.observation_error))
        self.assert_read_once()
        second = self.load()
        self.assertIs(second.observation, self.seen)
        self.assertIsNone(second.observation_error)
        self.assertEqual(self.capture.workspace.call_count, 2)
        self.assertEqual(self.read_previous.call_count, 2)

    def test_both_failures_are_distinct_not_successful_empty_reads(self):
        self.capture.workspace.side_effect = OSError("capture broken")
        self.read_previous.side_effect = OSError("observation broken")
        context = self.load()
        self.assertIsNone(context.workspace)
        self.assertIsNone(context.observation)
        self.assertIn("capture broken", str(context.workspace_error))
        self.assertIn("observation broken", str(context.observation_error))
        self.assert_read_once()

    def test_absent_workspace_and_observation_are_success_not_errors(self):
        self.capture.workspace.return_value = None
        self.read_previous.return_value = None
        context = self.load()
        self.assertIsNone(context.workspace)
        self.assertIsNone(context.observation)
        self.assertIsNone(context.workspace_error)
        self.assertIsNone(context.observation_error)
        self.assert_read_once()


class _Widget:
    """Stateful widget double, deliberately never imports/initializes GTK."""
    def __init__(self, *args, **kwargs):
        self.children = []
        self.parent = None
        self.signals = {}
        self.properties = dict(kwargs)
        self.properties.setdefault("visible", True)
        self.properties.setdefault("sensitive", True)
        self.properties.setdefault("text", kwargs.get("label", ""))
        self.properties.setdefault("active", False)
        self.group = [self]
        self.buffer = None

    def connect(self, signal, callback):
        self.signals.setdefault(signal, []).append(callback)

    def emit(self, signal, *args):
        for callback in self.signals.get(signal, ()):
            callback(self, *args)

    def clicked(self):
        self.emit("clicked")

    def set_active(self, active):
        if self.properties["active"] == active:
            return
        if active:
            for other in tuple(self.group):
                if other is not self:
                    other.set_active(False)
        self.properties["active"] = active
        self.emit("toggled")

    @classmethod
    def new_with_label_from_widget(cls, previous, label):
        widget = cls(label=label)
        if previous is not None:
            widget.group = previous.group
            widget.group.append(widget)
        return widget

    def add(self, child, *args, **kwargs):
        self.children.append(child)
        child.parent = self

    pack_start = pack_end = pack1 = pack2 = add_named = append_column = add

    def get_children(self):
        return self.children

    def get_parent(self):
        return self.parent

    def get_columns(self):
        return self.children

    def get_style_context(self):
        return Mock()

    def get_accessible(self):
        return Mock()

    def show_all(self):
        if not self.properties.get("no_show_all"):
            self.properties["visible"] = True
            for child in self.children:
                child.show_all()

    def get_buffer(self):
        if self.buffer is None:
            self.buffer = _Widget()
        return self.buffer

    def get_bounds(self):
        return 0, len(self.properties["text"])

    def get_text(self, *args):
        return self.properties["text"]

    def start(self):
        pass

    def stop(self):
        pass

    def __getattr__(self, name):
        if name.startswith("set_"):
            return lambda *args: self.properties.__setitem__(name[4:], args[0] if len(args) == 1 else args)
        if name.startswith("get_"):
            return lambda: self.properties.get(name[4:])
        raise AttributeError(name)


class _ListStore(list):
    def __init__(self, *types):
        super().__init__()

    def append(self, row):
        super().append(list(row))


def _headless_gtk():
    gtk = SimpleNamespace(**{name: _Widget for name in (
        "Window", "HeaderBar", "Box", "RadioButton", "SearchEntry", "Button", "TreeView",
        "CellRendererToggle", "TreeViewColumn", "CellRendererText", "ScrolledWindow", "Stack",
        "Label", "Paned", "TextView", "Spinner", "Separator",
    )})
    gtk.ListStore = _ListStore
    gtk.Orientation = SimpleNamespace(VERTICAL=1, HORIZONTAL=0)
    gtk.ShadowType = SimpleNamespace(IN=1)
    gtk.StackTransitionType = SimpleNamespace(NONE=0)
    gtk.WrapMode = SimpleNamespace(WORD_CHAR=1)
    return gtk


class PickerWorkspaceContextTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("termrecall.gui.ThreadPoolExecutor"))
        self.capture = Mock()
        self.capture.workspace.return_value = workspace()
        self.factory = Mock(return_value=self.capture)
        self.previous = self.enterContext(patch("termrecall.agent_snapshot.previous_boot_observation",
                                               return_value=observation()))
        self.live_scans = []
        for target in (
            "termrecall.agent_snapshot.live_agent_instances",
            "termrecall.agent_snapshot.live_tty_sessions",
            "termrecall.tty_inventory.live_tty_sessions",
            "termrecall.live_jobs.live_terminal_jobs",
        ):
            self.live_scans.append(self.enterContext(patch(target, side_effect=AssertionError("Unexpected live scan"))))
        self.picker = gui.Picker(_headless_gtk(), Mock(), self.factory, workspace_first=True)
        # Run the real refresh/completion handlers deterministically, no worker or GLib loop.
        self.jobs = self.enterContext(patch.object(self.picker, "submit_job", side_effect=self.complete_job))

    def tearDown(self):
        for scan in self.live_scans:
            scan.assert_not_called()

    def complete_job(self, work, completed, message):
        completed(work())

    def set_context(self, saved, seen, *, workspace_error=None, observation_error=None):
        context = SimpleNamespace(workspace=saved, observation=seen,
                                  workspace_error=workspace_error, observation_error=observation_error)
        self.picker.set_workspace_context(context)

    def panel_text(self):
        buffer = self.picker.workspace_observation.get_buffer()
        return buffer.get_text(*buffer.get_bounds(), True)

    def test_panel_is_separate_adjacent_read_only_and_contains_previous_source_link(self):
        picker = self.picker
        self.set_context(workspace(recovery_item()), observation())
        self.assertIs(picker.results.get_parent(), picker.workspace_context_panel.get_parent())
        self.assertIsNot(picker.results, picker.workspace_context_panel)
        self.assertFalse(picker.workspace_observation.get_editable())
        self.assertFalse(picker.workspace_observation.get_cursor_visible())
        self.assertIn(picker.open_previous, picker.workspace_context_panel.get_children())
        self.assertTrue(picker.workspace_context_panel.get_visible())
        self.assertIn("2026-01-02T03:04:00+00:00", picker.workspace_observation_status.get_text())
        self.assertIn("Read-only", picker.workspace_observation_status.get_text())
        self.assertIn("Old PID 812", self.panel_text())
        self.assertIn("902", self.panel_text())
        self.assertEqual([row[5] for row in picker.model], ["captured-tab"])
        self.assertEqual(picker.selected, set())

    def test_refresh_fetches_both_sources_once_without_live_scan(self):
        self.picker.refresh()
        self.factory.assert_called_once_with()
        self.capture.workspace.assert_called_once_with()
        self.previous.assert_called_once_with()
        self.assertEqual(self.jobs.call_count, 1)
        self.assertIn("Old PID 812", self.panel_text())

    def test_observation_only_cannot_select_or_restore_observed_rows(self):
        picker = self.picker
        self.set_context(None, observation())
        self.assertEqual(list(picker.model), [])
        self.assertEqual(picker.visible_ids, set())
        self.assertEqual(picker.selected, set())
        self.assertFalse(picker.restore.get_sensitive())
        self.assertFalse(picker.select_visible.get_sensitive())
        self.assertIn("Old PID 812", self.panel_text())
        with (patch.object(picker, "load_capture_choices") as choices,
              patch("termrecall.smart_restore.prepare_history") as prepare,
              patch("termrecall.smart_restore.launch_history") as launch):
            picker.select_visible.clicked()
            picker.restore.clicked()  # Guard must hold even for programmatic signals.
            picker.retry.clicked()
            choices.assert_not_called()
            prepare.assert_not_called()
            launch.assert_not_called()
        self.assertEqual(picker.selected, set())
        self.factory.assert_not_called()

    def test_real_captured_row_only_is_selected_and_sent_to_existing_review(self):
        picker = self.picker
        item = recovery_item()
        saved = workspace(item)
        self.set_context(saved, observation())
        picker.table.emit("row-activated", 0, picker.data_columns[0])
        self.assertEqual(picker.selected, {item.item_id})
        self.assertTrue(picker.restore.get_sensitive())
        with patch.object(picker, "load_capture_choices") as choices:
            picker.restore.clicked()
            choices.assert_called_once_with(saved, [item])
        self.assertIs(picker.workspace, saved)
        self.assertEqual(picker.total_rows, 1)
        self.assertEqual(len(picker.model), 1)
        self.assertEqual(picker.model[0][5], item.item_id)
        self.factory.assert_not_called()

    def test_alternate_terminal_preview_requests_only_preview_and_shows_close_only_dialog(self):
        picker = self.picker
        item = recovery_item()
        saved = workspace(item)
        self.set_context(saved, observation())
        picker.select_visible.clicked()
        self.assertTrue(picker.alternate.get_sensitive())

        client = Mock()
        action = RestoreFallbackAction.RESUME_BOUND
        response = RestoreFallbackPreviewResponse(
            saved.workspace_id, item.item_id, "kitty", "gnome-terminal", action,
            "/captured/project", None, RestoreFallbackConversation("pi", "verified-session"),
        )
        client.request.return_value = response
        self.factory.return_value = CaptureController(client)
        with (
            patch.object(picker, "choose_alternate", return_value=("gnome-terminal", action)) as choose,
            patch.object(picker, "show_text") as show,
            patch.object(picker, "load_capture_choices") as review,
        ):
            picker.alternate.clicked()
            choose.assert_called_once_with(item)
            show.assert_called_once_with("Alternate terminal preview", [
                ("Recorded terminal", "kitty"),
                ("Alternate terminal", "gnome-terminal"),
                ("Resume pi verified-session", "/captured/project"),
            ])
            review.assert_not_called()
        client.request.assert_called_once_with(RestoreFallbackPreviewRequest(
            saved.workspace_id, item.item_id, "gnome-terminal", action,
        ))
        self.assertEqual(picker.selected, {item.item_id})
        self.assertEqual(picker.status.get_text(), "Preview complete. No terminal launched.")

    def test_alternate_terminal_preview_requires_captured_row_and_explicit_choice(self):
        picker = self.picker
        item = recovery_item()
        self.set_context(workspace(item), observation())
        with patch.object(picker, "choose_alternate", return_value=None) as choose:
            picker.alternate.clicked()
            choose.assert_not_called()
            picker.select_visible.clicked()
            picker.alternate.clicked()
            choose.assert_called_once_with(item)
            self.factory.assert_not_called()

    def test_alternate_terminal_chooser_requires_target_and_defaults_to_directory_only(self):
        picker = self.picker
        terminal, action = Mock(), Mock()
        terminal.get_active_id.return_value = "gnome-terminal"
        action.get_active_id.return_value = RestoreFallbackAction.DIRECTORY_ONLY.value
        dialog = Mock()
        dialog.run.return_value = 1
        picker.gtk.ResponseType = SimpleNamespace(OK=1)
        picker.gtk.ComboBoxText = Mock(side_effect=[terminal, action])
        with patch.object(picker, "dialog", return_value=(dialog, Mock())):
            self.assertEqual(picker.choose_alternate(recovery_item()), (
                "gnome-terminal", RestoreFallbackAction.DIRECTORY_ONLY,
            ))
        dialog.set_response_sensitive.assert_called_once_with(1, False)
        signal, when_changed = terminal.connect.call_args.args
        self.assertEqual(signal, "changed")
        when_changed(terminal)
        dialog.set_response_sensitive.assert_called_with(1, True)
        action.set_active.assert_called_once_with(0)
        action.append.assert_any_call(RestoreFallbackAction.RESUME_BOUND.value, "Resume exact captured conversation")
        dialog.destroy.assert_called_once()


    def test_alternate_terminal_preview_rejects_mismatched_response(self):
        client = Mock()
        controller = CaptureController(client)
        action = RestoreFallbackAction.DIRECTORY_ONLY
        response = RestoreFallbackPreviewResponse(
            "workspace", "tab", "kitty", "gnome-terminal", action, "/captured/project", None, None,
        )
        for invalid in (
            object(), replace(response, workspace_id="other"), replace(response, item_id="other"),
            replace(response, target_adapter="konsole"), replace(response, action=RestoreFallbackAction.RESUME_BOUND),
        ):
            with self.subTest(invalid=invalid):
                client.request.return_value = invalid
                with self.assertRaisesRegex(ServiceUnavailable, "unexpected alternate-terminal preview"):
                    controller.preview_alternate("workspace", "tab", "gnome-terminal", action)

    def test_alternate_launch_requires_review_and_sends_exact_preview(self):
        picker = self.picker
        item = recovery_item()
        saved = workspace(item)
        self.set_context(saved, observation())
        picker.select_visible.clicked()
        action = RestoreFallbackAction.RESUME_BOUND
        preview = RestoreFallbackPreviewResponse(
            saved.workspace_id, item.item_id, "kitty", "gnome-terminal", action,
            item.directory, None, RestoreFallbackConversation("pi", item.bound_session_id),
        )
        request = RestoreFallbackPreviewRequest(saved.workspace_id, item.item_id, "gnome-terminal", action)
        result = RestoreResultResponse(
            saved.workspace_id, "launch-attempt", (OutcomeView(item.item_id, OutcomeKind.SUCCESS, "opened"),), (),
        )
        client = Mock()
        self.factory.return_value = CaptureController(client)
        client.request.side_effect = [preview, preview, result]
        with (
            patch.object(picker, "choose_alternate", return_value=("gnome-terminal", action)) as choose,
            patch.object(picker, "show_text", side_effect=[False, True]) as review,
            patch.object(picker, "show_outcomes") as outcomes,
        ):
            picker.open_alternate.clicked()
            client.request.assert_called_once_with(request)
            outcomes.assert_not_called()
            picker.open_alternate.clicked()
        choose.assert_called_with(item, launch=True)
        self.assertEqual(client.request.call_args_list, [
            call(request), call(request), call(RestoreFallbackExecuteRequest(preview)),
        ])
        review.assert_called_with("Review alternate terminal launch", [
            ("Recorded terminal", "kitty"),
            ("Alternate terminal", "gnome-terminal"),
            (f"Resume pi {item.bound_session_id}", item.directory),
        ], "Launch alternate terminal")
        outcomes.assert_called_once_with(result.outcomes)
        self.assertEqual(picker.selected, set())

    def test_alternate_launch_does_not_submit_after_window_closes(self):
        picker = self.picker
        item = recovery_item()
        saved = workspace(item)
        self.set_context(saved, observation())
        picker.select_visible.clicked()
        action = RestoreFallbackAction.DIRECTORY_ONLY
        preview = RestoreFallbackPreviewResponse(
            saved.workspace_id, item.item_id, "kitty", "gnome-terminal", action, item.directory, None, None,
        )
        client = Mock()
        self.factory.return_value = CaptureController(client)
        client.request.return_value = preview

        def close_during_review(*args):
            picker.closed = True
            return True

        with (
            patch.object(picker, "choose_alternate", return_value=("gnome-terminal", action)),
            patch.object(picker, "show_text", side_effect=close_during_review),
        ):
            picker.open_alternate.clicked()
        client.request.assert_called_once_with(
            RestoreFallbackPreviewRequest(saved.workspace_id, item.item_id, "gnome-terminal", action),
        )

    def test_uncertain_alternate_retry_needs_separate_confirmation_and_fresh_review(self):
        picker = self.picker
        item = recovery_item()
        saved = workspace(item)
        self.set_context(saved, observation())
        picker.select_visible.clicked()
        action = RestoreFallbackAction.DIRECTORY_ONLY
        preview = RestoreFallbackPreviewResponse(
            saved.workspace_id, item.item_id, "kitty", "gnome-terminal", action, item.directory, None, None,
        )
        retry = replace(preview, retry_attempt_id="launch-attempt")
        initial_result = RestoreResultResponse(
            saved.workspace_id, "launch-attempt",
            (OutcomeView(item.item_id, OutcomeKind.UNCERTAIN, "launch status uncertain"),), (item.item_id,),
        )
        retry_result = RestoreResultResponse(
            saved.workspace_id, "retry-attempt",
            (OutcomeView(item.item_id, OutcomeKind.SUCCESS, "opened"),), (),
        )
        client = Mock()
        self.factory.return_value = CaptureController(client)
        client.request.side_effect = [preview, initial_result, retry, retry, retry_result]
        retry_request = RestoreFallbackPreviewRequest(
            saved.workspace_id, item.item_id, "gnome-terminal", action, "launch-attempt",
        )
        with (
            patch.object(picker, "choose_alternate", return_value=("gnome-terminal", action)) as choose,
            patch.object(picker, "show_text", side_effect=[True, False, True, True]) as dialog,
            patch.object(picker, "show_outcomes") as outcomes,
        ):
            picker.open_alternate.clicked()
            self.assertIn("Check your open terminals", picker.status.get_text())
            self.assertEqual(picker.open_alternate.get_label(), "Retry alternate launch…")
            picker.open_alternate.clicked()
            self.assertEqual(client.request.call_args_list[-1], call(retry_request))
            picker.open_alternate.clicked()
        choose.assert_called_once_with(item, launch=True)
        self.assertEqual(client.request.call_args_list[-3:], [
            call(retry_request), call(retry_request), call(RestoreFallbackExecuteRequest(retry, True)),
        ])
        self.assertEqual(dialog.call_args_list[-2].args[2], "I checked my terminals")
        self.assertEqual(dialog.call_args_list[-1].args[2], "Launch alternate terminal")
        self.assertEqual(outcomes.call_args_list, [call(initial_result.outcomes), call(retry_result.outcomes)])

    def test_reopened_picker_discovers_durable_alternate_retry_and_requires_fresh_choices(self):
        picker = self.picker
        item = replace(
            recovery_item(), fallback_retry_attempt_id="prior-fallback", launch_uncertain=True,
            uncertain_attempt_id="prior-fallback",
        )
        saved = workspace(item)
        self.set_context(saved, observation())
        picker.select_visible.clicked()
        self.factory.assert_not_called()
        self.assertEqual(picker.open_alternate.get_label(), "Retry alternate launch…")
        action = RestoreFallbackAction.DIRECTORY_ONLY
        preview = RestoreFallbackPreviewResponse(
            saved.workspace_id, item.item_id, "kitty", "gnome-terminal", action, item.directory,
            None, None, "prior-fallback",
        )
        result = RestoreResultResponse(
            saved.workspace_id, "retry-attempt", (OutcomeView(item.item_id, OutcomeKind.SUCCESS, "opened"),), (),
        )
        client = Mock()
        client.request.side_effect = [preview, preview, preview, result]
        self.factory.return_value = CaptureController(client)
        preview_request = RestoreFallbackPreviewRequest(
            saved.workspace_id, item.item_id, "gnome-terminal", action, "prior-fallback",
        )
        with (
            patch.object(picker, "choose_alternate", return_value=("gnome-terminal", action)) as choose,
            patch.object(picker, "show_text", side_effect=[None, False, True, True]) as dialog,
            patch.object(picker, "show_outcomes"),
        ):
            picker.alternate.clicked()
            picker.open_alternate.clicked()
            self.assertEqual(client.request.call_args_list, [call(preview_request), call(preview_request)])
            picker.open_alternate.clicked()
        self.assertEqual(choose.call_args_list, [call(item), call(item, launch=True), call(item, launch=True)])
        self.assertEqual(client.request.call_args_list[-2:], [
            call(preview_request), call(RestoreFallbackExecuteRequest(preview, True)),
        ])
        self.assertEqual(dialog.call_args_list[-2].args[2], "I checked my terminals")
        self.assertEqual(dialog.call_args_list[-1].args[2], "Launch alternate terminal")

    def test_ordinary_uncertainty_does_not_label_alternate_as_a_retry(self):
        item = replace(recovery_item(), launch_uncertain=True, uncertain_attempt_id="ordinary-attempt")
        self.set_context(workspace(item), observation())
        self.picker.select_visible.clicked()
        self.assertEqual(self.picker.open_alternate.get_label(), "Review alternate launch…")
        self.factory.assert_not_called()

    def test_workspace_failure_keeps_observations_then_recovers_captured_rows(self):
        picker = self.picker
        self.set_context(None, observation(), workspace_error="capture disconnected")
        self.assertIn("capture disconnected", picker.status.get_text())
        self.assertEqual(list(picker.model), [])
        self.assertIn("Old PID 812", self.panel_text())
        self.assertFalse(picker.restore.get_sensitive())
        saved = workspace(recovery_item())
        self.set_context(saved, observation())
        self.assertIs(picker.workspace, saved)
        self.assertNotIn("capture disconnected", picker.status.get_text())
        self.assertEqual([row[5] for row in picker.model], ["captured-tab"])
        self.assertIn("Old PID 812", self.panel_text())

    def test_observation_failure_keeps_captured_rows_then_recovers_panel(self):
        picker = self.picker
        saved = workspace(recovery_item())
        self.set_context(saved, observation())
        self.set_context(saved, None, observation_error="observation unreadable")
        self.assertIs(picker.workspace, saved)
        self.assertEqual([row[5] for row in picker.model], ["captured-tab"])
        self.assertIn("unavailable", picker.workspace_observation_status.get_text().casefold())
        self.assertIn("observation unreadable", self.panel_text())
        self.assertNotIn("Old PID 812", self.panel_text())
        self.set_context(saved, observation())
        self.assertNotIn("unavailable", picker.workspace_observation_status.get_text().casefold())
        self.assertNotIn("observation unreadable", self.panel_text())
        self.assertIn("Old PID 812", self.panel_text())

    def test_previous_link_uses_separate_read_only_source_and_clears_capture_selection(self):
        picker = self.picker
        self.set_context(workspace(recovery_item()), observation())
        picker.select_visible.clicked()
        self.assertEqual(picker.selected, {"captured-tab"})
        picker.open_previous.clicked()
        self.assertTrue(picker.previous_source.get_active())
        self.assertFalse(picker.capture_source.get_active())
        self.assertTrue(picker.read_only)
        self.assertFalse(picker.workspace_context_panel.get_visible())
        self.assertEqual(picker.selected, set())
        self.assertFalse(picker.restore.get_visible())
        self.assertFalse(picker.alternate.get_visible())
        self.assertFalse(picker.select_visible.get_visible())
        self.assertTrue(picker.visible_ids)
        self.assertNotIn("captured-tab", picker.visible_ids)
        self.assertTrue(all(not row[0] for row in picker.model))
        self.previous.assert_called_once_with()
        self.factory.assert_not_called()


if __name__ == "__main__":
    unittest.main()

# SPDX-License-Identifier: GPL-3.0-or-later
import os
from unittest.mock import patch

import pytest

from termrecall.backends import RestoreCandidate
from termrecall.gui import Picker, _load_toolkit, run_gui
from termrecall.gui_capture import CaptureController
from termrecall.model import Outcome, OutcomeKind, RestorationLevel
from termrecall.protocol import (
    RecoveryItemView, RestoreListResponse, RestoreResultResponse, RestoreResultSummary, SafeExternalText,
)


def test_missing_graphical_dependencies_leaves_cli_available(capsys):
    with patch("termrecall.gui._load_toolkit", side_effect=ImportError):
        assert run_gui() == 3
    assert "termrecall restore" in capsys.readouterr().err


@pytest.mark.desktop
@pytest.mark.skipif(os.environ.get("TERMRECALL_DESKTOP_TEST") != "1", reason="requires an opt-in GTK display")
def test_gtk_picker_search_select_review_and_launch(tmp_path, monkeypatch):
    gtk, glib = _load_toolkit()
    assert gtk.init_check([])[0]
    picker = Picker(gtk, glib, object)
    opened = []
    session_id = "exact-session-id"

    def launch(items):
        opened.extend(items)
        return (Outcome("first", OutcomeKind.SUCCESS, "tab opened"),)

    monkeypatch.setattr("termrecall.smart_restore.launch_history", launch)
    date = "2026-11-26T10:00:00Z"
    picker.window.show_all()
    try:
        picker.set_history((
            RestoreCandidate("first", "pi", session_id, str(tmp_path), "pagination", date, date, "pi --resume", "timestamp"),
            RestoreCandidate("second", "codex", "other", str(tmp_path), "indexes", date, date, "codex resume other", "timestamp"),
        ))
        picker.search.set_text("pi pagination")
        picker.render_rows()
        assert len(picker.model) == 1
        picker.toggle_row(None, "0")

        def respond(title, response):
            def find_dialog():
                for window in gtk.Window.list_toplevels():
                    if window.get_title() == title and window.is_visible():
                        window.response(response)
                        return False
                return True
            glib.timeout_add(10, find_dialog)

        respond("Review restore", gtk.ResponseType.CANCEL)
        picker.review()
        assert opened == []

        respond("Review restore", gtk.ResponseType.OK)
        respond("Restore results", gtk.ResponseType.CANCEL)
        picker.review()
        deadline = glib.get_monotonic_time() + 2_000_000
        while picker.busy and glib.get_monotonic_time() < deadline:
            gtk.main_iteration_do(True)
        assert [item.candidate.session_id for item in opened] == [session_id]
        assert not picker.selected
    finally:
        picker.window.destroy()


@pytest.mark.desktop
@pytest.mark.skipif(os.environ.get("TERMRECALL_DESKTOP_TEST") != "1", reason="requires an opt-in GTK display")
def test_gtk_captured_workspace_asks_for_exact_action_and_final_approval(tmp_path):
    gtk, glib = _load_toolkit()
    assert gtk.init_check([])[0]
    submitted = []

    class FixtureController(CaptureController):
        def submit(self, plan):
            submitted.append(plan)
            return RestoreResultResponse("workspace", "attempt", (), (), RestoreResultSummary(1, 0, 0, 0, 0, 0))

        def workspace(self):
            return RestoreListResponse("workspace", (), ())

    def all_widgets(parent):
        yield parent
        if isinstance(parent, gtk.Container):
            for child in parent.get_children():
                yield from all_widgets(child)

    picker = Picker(gtk, glib, FixtureController, True)
    picker.window.show_all()
    item = RecoveryItemView(
        "item", "shell", SafeExternalText.catalog("previous_boot"), RestorationLevel.PARTIAL,
        str(tmp_path), None, None, False, bound_session_id="pi-exact", agent_tool="pi",
    )
    try:
        picker.set_workspace(RestoreListResponse("workspace", (item,), ()))
        picker.toggle_row(None, "0")

        def answer_dialog():
            for window in gtk.Window.list_toplevels():
                if not isinstance(window, gtk.Dialog) or not window.is_visible():
                    continue
                widgets = tuple(all_widgets(window.get_content_area()))
                if window.get_title() == "Choose what each tab opens":
                    next(widget for widget in widgets if isinstance(widget, gtk.ComboBoxText)).set_active(1)
                    window.response(gtk.ResponseType.OK)
                elif window.get_title() == "Review restore":
                    assert not submitted
                    assert any("pi-exact" in widget.get_text() for widget in widgets if isinstance(widget, gtk.Label))
                    window.response(gtk.ResponseType.OK)
                elif window.get_title() == "Restore results":
                    window.response(gtk.ResponseType.CANCEL)
                    return False
            return True

        glib.timeout_add(10, answer_dialog)
        picker.review()
        deadline = glib.get_monotonic_time() + 2_000_000
        while picker.busy and glib.get_monotonic_time() < deadline:
            gtk.main_iteration_do(True)
        assert [plan.request.approved_item_ids for plan in submitted] == [("item",)]
    finally:
        picker.window.destroy()

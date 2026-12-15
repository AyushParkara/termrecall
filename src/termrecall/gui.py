# SPDX-License-Identifier: GPL-3.0-or-later
"""Optional GTK interface for live terminals and both restore pickers."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys

from termrecall.backends import RestoreCandidate, candidates_from_timestamp, relative_time
from termrecall.smart_query import apply_query, parse_query


def _load_toolkit():
    try:
        import gi
    except ModuleNotFoundError as exc:
        if exc.name != "gi":
            raise
        # Debian packages install the binding outside isolated application venvs.
        path = "/usr/lib/python3/dist-packages"
        sys.path.append(path)
        try:
            import gi
        finally:
            sys.path.remove(path)
    gi.require_version("Gtk", "3.0")
    from gi.repository import GLib, Gtk

    return Gtk, GLib


def run_gui(workspace_first: bool = False, *, live_first: bool = False) -> int:
    try:
        gtk, glib = _load_toolkit()
        ready, _ = gtk.init_check([])
        if not ready:
            raise RuntimeError("display unavailable")
    except (ImportError, RuntimeError, ValueError) as exc:
        print(f"TermRecall GUI is unavailable ({exc}). Use termrecall restore in a terminal.", file=sys.stderr)
        return 3

    from termrecall.gui_capture import CaptureController

    picker = Picker(gtk, glib, CaptureController, workspace_first, live_first=live_first)
    picker.window.show_all()
    picker.refresh()
    gtk.main()
    return 0


class Picker:
    def __init__(self, gtk, glib, capture_factory, workspace_first=False, *, live_first=False):
        self.gtk, self.glib = gtk, glib
        self.capture_factory = capture_factory
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="termrecall-gui")
        self.closed = False
        self.history = ()
        self.live_shells = ()
        self.workspace = None
        self.selected = set()
        self.visible_ids = set()
        self.total_rows = 0
        self.retry_id = None
        self.busy = False
        self.window = gtk.Window(title="TermRecall")
        self.window.set_default_size(940, 600)
        self.window.connect("destroy", self.close)
        header = gtk.HeaderBar(title="TermRecall", show_close_button=True)
        self.window.set_titlebar(header)

        content = gtk.Box(orientation=gtk.Orientation.VERTICAL, spacing=12, margin=20)
        self.window.add(content)
        controls = gtk.Box(spacing=12)
        content.pack_start(controls, False, False, 0)
        self.sources = gtk.Box()
        self.sources.get_style_context().add_class("linked")
        self.history_source = gtk.RadioButton.new_with_label_from_widget(None, "Saved conversations")
        self.capture_source = gtk.RadioButton.new_with_label_from_widget(self.history_source, "Captured workspace")
        self.live_source = gtk.RadioButton.new_with_label_from_widget(self.history_source, "Live terminals")
        for button, description in (
            (self.history_source, "Reopen conversations from local coding agent history"),
            (self.live_source, "See detected open Bash tabs without restoring anything"),
            (self.capture_source, "Recover captured terminal tabs and their working directories"),
        ):
            button.set_mode(False)
            button.set_tooltip_text(description)
            self.sources.pack_start(button, False, False, 0)
        if live_first:
            self.live_source.set_active(True)
        elif workspace_first:
            self.capture_source.set_active(True)
        controls.pack_start(self.sources, False, False, 0)
        self.search = gtk.SearchEntry()
        self.search.get_accessible().set_name("Search restore items")
        self.update_search_placeholder()
        self.search.connect("search-changed", lambda *_: self.render_rows())
        controls.pack_start(self.search, True, True, 0)
        self.reload = gtk.Button(label="Refresh")
        self.reload.connect("clicked", lambda *_: self.refresh())
        controls.pack_start(self.reload, False, False, 0)

        self.model = gtk.ListStore(bool, str, str, str, str, str)
        table = gtk.TreeView(model=self.model, enable_search=False, headers_visible=True)
        toggle = gtk.CellRendererToggle(activatable=True, xpad=10)
        toggle.connect("toggled", self.toggle_row)
        self.selection_column = gtk.TreeViewColumn("Select", toggle, active=0)
        table.append_column(self.selection_column)
        self.data_columns = []
        columns = (("Tool", 100), ("Conversation or action", 190), ("Folder", 195), ("Last activity", 102))
        for index, (name, width) in enumerate(columns, 1):
            cell = gtk.CellRendererText(
                ellipsize=2 if index == 3 else 3, xpad=6, ypad=7,
                weight=600 if index == 2 else 400,
            )
            column = gtk.TreeViewColumn(name, cell, text=index)
            column.set_resizable(True)
            column.set_min_width(width)
            column.set_expand(index in (2, 3))
            table.append_column(column)
            self.data_columns.append(column)
        table.connect("row-activated", lambda _, path, __: self.toggle_row(None, path))
        scroll = gtk.ScrolledWindow(shadow_type=gtk.ShadowType.IN)
        scroll.add(table)
        self.results = gtk.Stack(transition_type=gtk.StackTransitionType.NONE)
        self.results.add_named(scroll, "rows")
        self.empty = gtk.Label(xalign=0.5, yalign=0.5, wrap=True, margin=20)
        self.empty.get_style_context().add_class("dim-label")
        self.results.add_named(self.empty, "empty")
        content.pack_start(self.results, True, True, 0)

        feedback = gtk.Box(spacing=9)
        content.pack_start(feedback, False, False, 0)
        self.spinner = gtk.Spinner()
        self.spinner.set_no_show_all(True)
        feedback.pack_start(self.spinner, False, False, 0)
        self.status = gtk.Label(xalign=0, wrap=True)
        feedback.pack_start(self.status, True, True, 0)
        content.pack_start(gtk.Separator(orientation=gtk.Orientation.HORIZONTAL), False, False, 0)
        footer = gtk.Box(spacing=12)
        content.pack_start(footer, False, False, 0)
        self.count = gtk.Label(xalign=0)
        footer.pack_start(self.count, True, True, 0)
        self.select_visible = gtk.Button(label="Select shown")
        self.select_visible.set_no_show_all(True)
        self.select_visible.connect("clicked", self.select_shown)
        footer.pack_start(self.select_visible, False, False, 0)
        self.clear = gtk.Button(label="Clear selection")
        self.clear.set_no_show_all(True)
        self.clear.connect("clicked", self.clear_selection)
        footer.pack_start(self.clear, False, False, 0)
        self.restore = gtk.Button(label="Review selection…")
        self.restore.set_no_show_all(True)
        self.restore.get_style_context().add_class("suggested-action")
        self.restore.connect("clicked", self.review)
        footer.pack_end(self.restore, False, False, 0)
        self.retry = gtk.Button(label="Retry Remaining…")
        self.retry.set_no_show_all(True)
        self.retry.connect("clicked", self.review_retry)
        footer.pack_end(self.retry, False, False, 0)
        self.history_source.connect("toggled", self.change_source)
        self.capture_source.connect("toggled", self.change_source)
        self.live_source.connect("toggled", self.change_source)
        self.update_controls()

    def close(self, *_):
        self.closed = True
        self.executor.shutdown(wait=False, cancel_futures=True)
        if self.gtk.main_level():
            self.gtk.main_quit()

    @property
    def captured(self):
        return self.capture_source.get_active()

    @property
    def live(self):
        return self.live_source.get_active()

    def update_search_placeholder(self):
        self.search.set_placeholder_text(
            "Search terminals by emulator, folder, or PID" if self.live
            else "Search captured tabs by tool or folder" if self.captured
            else "Search conversations by tool, folder, date, or text"
        )

    def submit_job(self, work, completed, message):
        self.busy = True
        self.status.set_text(message)
        self.update_controls()

        def finish(future):
            if not self.closed:
                self.busy = False
                try:
                    result = future.result()
                except (OSError, RuntimeError, ValueError) as exc:
                    self.status.set_text(str(exc))
                else:
                    completed(result)
                self.update_controls()
            return False

        self.executor.submit(work).add_done_callback(lambda future: self.glib.idle_add(finish, future))

    def update_controls(self):
        if self.closed:
            return
        self.sources.set_sensitive(not self.busy)
        self.reload.set_sensitive(not self.busy)
        self.selection_column.set_visible(not self.live)
        for column, restore_title, live_title in zip(
            self.data_columns, ("Tool", "Conversation or action", "Folder", "Last activity"),
            ("Terminal", "Shell PID", "Folder", "Detection"), strict=True,
        ):
            column.set_title(live_title if self.live else restore_title)
        self.restore.set_visible(not self.live)
        self.clear.set_visible(not self.live)
        self.restore.set_sensitive(not self.busy and not self.live and bool(self.selected))
        self.retry.set_sensitive(not self.busy)
        self.retry.set_visible(self.captured and self.retry_id is not None)
        self.select_visible.set_visible(self.captured)
        self.select_visible.set_sensitive(not self.busy and bool(self.visible_ids - self.selected))
        self.clear.set_sensitive(not self.busy and bool(self.selected))
        selected = len(self.selected)
        hidden = selected - len(self.selected & self.visible_ids)
        shown = len(self.visible_ids)
        count = f"{shown} shown" if shown == self.total_rows else f"{shown} of {self.total_rows} shown"
        self.count.set_text(count if self.live else
                            f"{count} · {selected} selected" + (f" ({hidden} hidden)" if hidden else ""))
        self.spinner.set_visible(self.busy)
        if self.busy:
            self.spinner.start()
        else:
            self.spinner.stop()
        if self.search.get_text().strip() and self.total_rows:
            empty = "No matches. Change or clear the search to see more."
        elif self.live:
            empty = "No supported open Bash tabs detected. Other shells and terminal emulators may not appear."
        elif self.captured:
            empty = "No terminal tabs are available to recover. Check Live terminals for open tabs."
        else:
            empty = "No saved conversations found."
        self.empty.set_text("" if self.busy else empty)
        self.results.set_visible_child_name("rows" if shown else "empty")

    def change_source(self, button):
        if self.closed or not button.get_active():
            return
        self.selected.clear()
        self.search.set_text("")
        self.update_search_placeholder()
        self.refresh()

    def refresh(self):
        self.selected.clear()
        self.visible_ids.clear()
        self.total_rows = 0
        self.model.clear()
        if self.live:
            from termrecall.processes import live_terminal_shells

            self.live_shells = ()
            self.submit_job(live_terminal_shells, self.set_live_shells, "Scanning open Bash tabs…")
        elif self.captured:
            self.workspace = None
            self.submit_job(lambda: self.capture_factory().workspace(), self.set_workspace, "Reading captured workspace…")
        else:
            self.history = ()
            self.submit_job(lambda: candidates_from_timestamp(Path.home()), self.set_history, "Reading saved conversations…")

    def set_live_shells(self, shells):
        self.live_shells = shells
        self.status.set_text("Read-only view of open Bash tabs. Refresh to scan again; this does not change recovery.")
        self.render_rows()

    def set_workspace(self, workspace):
        self.workspace = workspace
        self.status.set_text("Choose tabs to recover from the last captured workspace." if workspace.items else "")
        self.render_rows()

    def set_history(self, history):
        self.history = history
        self.status.set_text("Choose conversations to resume in a terminal." if history else "")
        self.render_rows()

    def render_rows(self):
        if self.closed:
            return
        if self.live:
            self.render_live_rows()
            return
        if self.captured:
            rows = tuple(
                RestoreCandidate(
                    item.item_id, item.agent_tool or "Shell", item.bound_session_id,
                    item.directory, item.resume_summary, "", self.workspace.captured_at, "", "capture",
                    title=item.resume_summary or item.bound_session_id
                    or (item.replay_display.value if item.replay_display else "")
                    or ("Choose a conversation" if item.agent_tool and not item.directory_warning else "Open folder"),
                )
                for item in self.workspace.items
            ) if self.workspace else ()
        else:
            rows = self.history
        self.total_rows = len(rows)
        query = self.search.get_text().strip()
        if query:
            rows = apply_query(rows, parse_query(query, known_tools={r.tool.casefold() for r in rows}))
        self.visible_ids = {row.item_id for row in rows}
        self.model.clear()
        for row in rows:
            tool = {"pi": "Pi", "codex": "Codex", "opencode": "OpenCode", "hermes": "Hermes"}.get(row.tool, row.tool)
            self.model.append((
                row.item_id in self.selected, tool, row.display_name,
                row.cwd, relative_time(row.last_activity), row.item_id,
            ))
        self.update_controls()

    def render_live_rows(self):
        query = self.search.get_text().casefold().split()
        self.total_rows = len(self.live_shells)
        self.visible_ids.clear()
        self.model.clear()
        for shell in self.live_shells:
            pid = str(shell.identity.pid)
            haystack = f"{shell.adapter} {pid} {shell.cwd}".casefold()
            if not all(term in haystack for term in query):
                continue
            self.visible_ids.add(shell.shell_id)
            label = "Live only" if shell.adapter == "yakuake" else "Detected"
            self.model.append((False, shell.adapter, pid, shell.cwd, label, shell.shell_id))
        self.update_controls()

    def select_shown(self, *_):
        if not self.busy:
            self.selected.update(self.visible_ids)
            for row in self.model:
                row[0] = True
            self.update_controls()

    def clear_selection(self, *_):
        if not self.busy:
            self.selected.clear()
            for row in self.model:
                row[0] = False
            self.update_controls()

    def toggle_row(self, _, path):
        if self.busy or self.live:
            return
        row = self.model[path]
        row[0] = not row[0]
        if row[0]:
            self.selected.add(row[5])
        else:
            self.selected.discard(row[5])
        self.update_controls()

    def review(self, *_):
        if self.busy or self.live:
            return
        if self.captured:
            rows = [item for item in self.workspace.items if item.item_id in self.selected]
            self.load_capture_choices(self.workspace, rows)
            return
        from termrecall.smart_restore import launch_history, prepare_history

        chosen = [row for row in self.history if row.item_id in self.selected]
        prepared = prepare_history(chosen)
        prepared_ids = {item.candidate.item_id for item in prepared}
        skipped = tuple(("Unavailable directory", row.cwd) for row in chosen
                        if row.item_id not in prepared_ids)
        if not prepared:
            self.show_text("Directories unavailable", skipped)
            return
        entries = tuple((item.action, str(item.directory)) for item in prepared) + skipped
        if self.show_text("Review restore", entries, "Restore"):
            self.submit_job(lambda: launch_history(prepared), self.history_completed, "Opening selected conversations…")

    def review_retry(self, *_):
        attempt = self.retry_id

        def loaded(workspace):
            if workspace.items:
                self.load_capture_choices(workspace, workspace.items, attempt)
            else:
                self.retry_id = None
                self.status.set_text("There are no remaining items in this attempt.")

        self.submit_job(lambda: self.capture_factory().retry_workspace(attempt), loaded, "Checking remaining tabs…")

    def load_capture_choices(self, workspace, rows, attempt=None):
        if not rows:
            return
        controller = self.capture_factory()

        def read_options():
            return {
                item.item_id: controller.options(workspace.workspace_id, item, attempt if item.retry_resume_key else None)
                for item in rows if item.agent_tool and not item.directory_warning
                and item.level.value != "unavailable"
                and (item.retry_resume_key or not item.bound_session_id)
            }

        def review(options):
            uncertain = any(item.launch_uncertain for item in rows)
            if uncertain and not attempt:
                self.status.set_text("A launch may already have opened. Retry its original attempt.")
                self.retry_id = next((item.uncertain_attempt_id for item in rows if item.uncertain_attempt_id), self.retry_id)
                return
            if uncertain and not self.show_text(
                "Some tabs may already be open",
                (("Check existing windows before retrying these tabs.", ""),), "Continue to review",
            ):
                return
            actionable = [
                item for item in rows
                if item.level.value != "unavailable" and not item.directory_warning and (
                    options.get(item.item_id)
                    or (item.bound_session_id and not item.retry_resume_key)
                    or (item.replay_eligible and item.replay_display and not item.agent_tool)
                )
            ]
            choices = self.choose_actions(actionable, options) if actionable else {}
            if choices is None:
                return
            try:
                plan = controller.prepare(
                    workspace, [item.item_id for item in rows], choices, attempt_id=attempt, uncertain=uncertain,
                )
            except (OSError, ValueError, RuntimeError) as exc:
                self.status.set_text(str(exc))
                return
            if self.show_text("Review restore", plan.rows, "Restore"):
                self.submit_job(lambda: controller.submit(plan), self.capture_completed, "Opening selected tabs…")

        self.submit_job(read_options, review, "Checking available restore actions…")

    def choose_actions(self, items, available):
        dialog, content = self.dialog("Choose what each tab opens", "Review…")
        controls = []
        for item in items:
            row = self.gtk.Box(orientation=self.gtk.Orientation.VERTICAL, spacing=6)
            content.pack_start(row, False, False, 0)
            directory = self.gtk.Label(label=item.directory, xalign=0, wrap=True, selectable=True)
            directory.get_style_context().add_class("dim-label")
            row.pack_start(directory, False, False, 0)
            choices = self.gtk.ComboBoxText()
            choices.get_accessible().set_name(f"Restore action for {item.directory}")
            choices.append_text("Open directory only")
            values = [False]
            for option in available.get(item.item_id, ()):
                choices.append_text(f"Resume {item.agent_tool} {option.session_id}   {option.summary}")
                values.append(option)
            if not item.directory_warning:
                if item.bound_session_id and not item.retry_resume_key:
                    choices.append_text(f"Resume {item.agent_tool} {item.bound_session_id}")
                    values.append(True)
                elif item.replay_eligible and item.replay_display and not item.agent_tool:
                    choices.append_text(f"Restart {item.replay_display.value}")
                    values.append(True)
            choices.set_active(1 if item.retry_resume_key and len(values) == 2 else 0)
            row.pack_start(choices, False, False, 0)
            controls.append((item.item_id, choices, values))
        dialog.show_all()
        approved = dialog.run() == self.gtk.ResponseType.OK
        result = {key: values[choice.get_active()] for key, choice, values in controls}
        dialog.destroy()
        return result if approved else None

    def dialog(self, title, action=None):
        gtk = self.gtk
        dialog = gtk.Dialog(title=title, transient_for=self.window, modal=True)
        dialog.set_default_size(700, 400)
        dialog.add_button("Cancel" if action else "Close", gtk.ResponseType.CANCEL)
        if action:
            button = dialog.add_button(action, gtk.ResponseType.OK)
            button.get_style_context().add_class("suggested-action")
        dialog.set_default_response(gtk.ResponseType.CANCEL)
        scroll = gtk.ScrolledWindow()
        dialog.get_content_area().pack_start(scroll, True, True, 0)
        box = gtk.Box(orientation=gtk.Orientation.VERTICAL, margin=16, spacing=12)
        scroll.add(box)
        return dialog, box

    def show_text(self, title, entries, action=None):
        dialog, content = self.dialog(title, action)
        for index, (text, detail) in enumerate(entries):
            if index:
                content.pack_start(self.gtk.Separator(orientation=self.gtk.Orientation.HORIZONTAL), False, False, 0)
            row = self.gtk.Box(orientation=self.gtk.Orientation.VERTICAL, spacing=4)
            content.pack_start(row, False, False, 0)
            row.pack_start(self.gtk.Label(label=text, xalign=0, wrap=True, selectable=True), False, False, 0)
            if detail:
                label = self.gtk.Label(label=detail, xalign=0, wrap=True, selectable=True)
                label.get_style_context().add_class("dim-label")
                row.pack_start(label, False, False, 0)
        dialog.show_all()
        approved = dialog.run() == self.gtk.ResponseType.OK
        dialog.destroy()
        return approved

    def show_outcomes(self, outcomes):
        rows = tuple((
            f"{item.kind.value.title()} · {item.item_id}",
            item.message if isinstance(item.message, str) else item.message.value,
        ) for item in outcomes)
        self.show_text("Restore results", rows)

    def history_completed(self, outcomes):
        self.selected = {item.item_id for item in outcomes if item.kind.value in {"failure", "skip"}}
        self.render_rows()
        self.show_outcomes(outcomes)
        if any(item.kind.value == "uncertain" for item in outcomes):
            self.status.set_text("Check your open terminals before trying any unconfirmed conversation again.")
        elif self.selected:
            self.status.set_text("Failed items are still selected. Review them before retrying.")
        else:
            self.status.set_text("Restore finished.")

    def capture_completed(self, response):
        self.retry_id = response.attempt_id if (
            any(outcome.kind.value in {"failure", "skip", "uncertain"} for outcome in response.outcomes)
            or response.summary and (response.summary.failure or response.summary.skip or response.summary.uncertain)
        ) else None
        if response.summary:
            summary = response.summary
            self.show_text("Restore results", ((
                f"{summary.success} opened, {summary.warning} with warnings, "
                f"{summary.failure} failed, {summary.skip} skipped, {summary.uncertain} unconfirmed.", "",
            ),))
        else:
            self.show_outcomes(response.outcomes)
        self.refresh()

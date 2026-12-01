# SPDX-License-Identifier: GPL-3.0-or-later
"""Optional GTK interface for the saved-history and captured-workspace pickers."""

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


def run_gui(workspace_first: bool = False) -> int:
    try:
        gtk, glib = _load_toolkit()
        ready, _ = gtk.init_check([])
        if not ready:
            raise RuntimeError("display unavailable")
    except (ImportError, RuntimeError, ValueError) as exc:
        print(f"TermRecall GUI is unavailable ({exc}). Use termrecall restore in a terminal.", file=sys.stderr)
        return 3

    from termrecall.gui_capture import CaptureController

    picker = Picker(gtk, glib, CaptureController, workspace_first)
    picker.window.show_all()
    picker.refresh()
    gtk.main()
    return 0


class Picker:
    def __init__(self, gtk, glib, capture_factory, workspace_first=False):
        self.gtk, self.glib = gtk, glib
        self.capture_factory = capture_factory
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="termrecall-gui")
        self.closed = False
        self.history = ()
        self.workspace = None
        self.selected = set()
        self.retry_id = None
        self.busy = False
        self.window = gtk.Window(title="TermRecall")
        self.window.set_default_size(940, 550)
        self.window.connect("destroy", self.close)
        header = gtk.HeaderBar(title="TermRecall", show_close_button=True)
        self.window.set_titlebar(header)

        content = gtk.Box(orientation=gtk.Orientation.VERTICAL, spacing=14, margin=18)
        self.window.add(content)
        controls = gtk.Box(spacing=12)
        content.pack_start(controls, False, False, 0)
        self.source = gtk.ComboBoxText()
        self.source.append("history", "Saved Conversations")
        self.source.append("capture", "Last Workspace")
        self.source.set_active_id("capture" if workspace_first else "history")
        self.source.connect("changed", self.change_source)
        controls.pack_start(self.source, False, False, 0)
        self.search = gtk.SearchEntry(placeholder_text="Search tool, folder, date, or conversation")
        self.search.connect("search-changed", lambda *_: self.render_rows())
        controls.pack_start(self.search, True, True, 0)
        self.reload = gtk.Button(label="Refresh")
        self.reload.connect("clicked", lambda *_: self.refresh())
        controls.pack_start(self.reload, False, False, 0)

        self.model = gtk.ListStore(bool, str, str, str, str, str)
        table = gtk.TreeView(model=self.model, enable_search=False, headers_visible=True)
        toggle = gtk.CellRendererToggle(activatable=True)
        toggle.connect("toggled", self.toggle_row)
        table.append_column(gtk.TreeViewColumn("Pick", toggle, active=0))
        columns = (("Tool", 84), ("Conversation / activity", 230), ("Directory", 220), ("Last activity", 100))
        for index, (name, width) in enumerate(columns, 1):
            cell = gtk.CellRendererText(ellipsize=2 if index == 3 else 3)
            column = gtk.TreeViewColumn(name, cell, text=index)
            column.set_resizable(True)
            column.set_min_width(width)
            column.set_expand(index in (2, 3))
            table.append_column(column)
        table.connect("row-activated", lambda _, path, __: self.toggle_row(None, path))
        scroll = gtk.ScrolledWindow(shadow_type=gtk.ShadowType.IN)
        scroll.add(table)
        content.pack_start(scroll, True, True, 0)

        self.status = gtk.Label(xalign=0, wrap=True)
        content.pack_start(self.status, False, False, 0)
        footer = gtk.Box(spacing=12)
        content.pack_start(footer, False, False, 0)
        self.count = gtk.Label(xalign=0)
        footer.pack_start(self.count, True, True, 0)
        self.restore = gtk.Button(label="Restore Selected…")
        self.restore.get_style_context().add_class("suggested-action")
        self.restore.connect("clicked", self.review)
        footer.pack_end(self.restore, False, False, 0)
        self.retry = gtk.Button(label="Retry Remaining…")
        self.retry.set_no_show_all(True)
        self.retry.connect("clicked", self.review_retry)
        footer.pack_end(self.retry, False, False, 0)

    def close(self, *_):
        self.closed = True
        self.executor.shutdown(wait=False, cancel_futures=True)
        if self.gtk.main_level():
            self.gtk.main_quit()

    @property
    def captured(self):
        return self.source.get_active_id() == "capture"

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
        self.source.set_sensitive(not self.busy)
        self.reload.set_sensitive(not self.busy)
        self.restore.set_sensitive(not self.busy and bool(self.selected))
        self.retry.set_sensitive(not self.busy)
        self.retry.set_visible(self.captured and self.retry_id is not None)
        self.count.set_text(f"{len(self.selected)} selected")

    def change_source(self, *_):
        if self.closed:
            return
        self.selected.clear()
        self.search.set_text("")
        self.refresh()

    def refresh(self):
        self.selected.clear()
        self.model.clear()
        if self.captured:
            self.workspace = None
            self.submit_job(lambda: self.capture_factory().workspace(), self.set_workspace, "Reading captured workspace…")
        else:
            self.history = ()
            self.submit_job(lambda: candidates_from_timestamp(Path.home()), self.set_history, "Reading saved conversations…")

    def set_workspace(self, workspace):
        self.workspace = workspace
        self.status.set_text(
            "Select the tabs to recover." if workspace.items else "There are no captured tabs to recover."
        )
        self.render_rows()

    def set_history(self, history):
        self.history = history
        self.status.set_text(
            "Select the conversations to reopen." if history else "No saved conversations were found."
        )
        self.render_rows()

    def render_rows(self):
        if self.closed:
            return
        if self.captured:
            rows = tuple(
                RestoreCandidate(
                    item.item_id, item.agent_tool or "Shell", item.bound_session_id,
                    item.directory, item.resume_summary, "", self.workspace.captured_at, "", "capture",
                    title=item.resume_summary or item.bound_session_id
                    or (item.replay_display.value if item.replay_display else "Open directory"),
                )
                for item in self.workspace.items
            ) if self.workspace else ()
        else:
            rows = self.history
        query = self.search.get_text().strip()
        if query:
            rows = apply_query(rows, parse_query(query, known_tools={r.tool.casefold() for r in rows}))
        self.model.clear()
        for row in rows:
            tool = {"pi": "Pi", "codex": "Codex", "opencode": "OpenCode", "hermes": "Hermes"}.get(row.tool, row.tool)
            self.model.append((
                row.item_id in self.selected, tool, row.display_name,
                row.cwd, relative_time(row.last_activity), row.item_id,
            ))
        self.update_controls()

    def toggle_row(self, _, path):
        if self.busy:
            return
        row = self.model[path]
        row[0] = not row[0]
        if row[0]:
            self.selected.add(row[5])
        else:
            self.selected.discard(row[5])
        self.update_controls()

    def review(self, *_):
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
            choices = self.choose_actions(rows, options)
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
            content.pack_start(self.gtk.Label(label=item.directory, xalign=0, wrap=True, selectable=True), False, False, 0)
            choices = self.gtk.ComboBoxText()
            choices.append_text("Open directory only")
            values = [False]
            for option in available.get(item.item_id, ()):
                choices.append_text(f"Resume {item.agent_tool} {option.session_id}   {option.summary}")
                values.append(option)
            if not item.directory_warning:
                if item.bound_session_id and not item.retry_resume_key:
                    choices.append_text(f"Resume {item.agent_tool} {item.bound_session_id}")
                    values.append(True)
                elif item.replay_eligible and item.replay_display:
                    choices.append_text(f"Restart {item.replay_display.value}")
                    values.append(True)
            choices.set_active(1 if item.retry_resume_key and len(values) == 2 else 0)
            content.pack_start(choices, False, False, 0)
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
        for text, directory in entries:
            content.pack_start(self.gtk.Label(
                label="\n".join(part for part in (text, directory) if part), xalign=0,
                wrap=True, selectable=True,
            ), False, False, 0)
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

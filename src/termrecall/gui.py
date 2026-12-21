# SPDX-License-Identifier: GPL-3.0-or-later
"""Optional GTK interface for terminal observations and restore pickers."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
import os
from pathlib import Path
import sys

from termrecall.backends import RestoreCandidate, candidates_from_timestamp, relative_time
from termrecall.smart_query import apply_query, parse_query
from termrecall.lifecycle_fs import ConcurrentLifecycleChange, UnsafeLifecyclePath


_READ_ERRORS = (ConcurrentLifecycleChange, OSError, RuntimeError, UnsafeLifecyclePath, ValueError)


@dataclass(frozen=True)
class _WorkspaceContext:
    workspace: object = None
    observation: object = None
    workspace_error: str | None = None
    observation_error: str | None = None


def _load_workspace_context(capture_factory, read_previous):
    """Read separate sources without matching observations to recovery items."""
    workspace = observation = workspace_error = observation_error = None
    try:
        workspace = capture_factory().workspace()
    except _READ_ERRORS as exc:
        workspace_error = str(exc) or "Could not read captured workspace."
    try:
        observation = read_previous()
    except _READ_ERRORS as exc:
        observation_error = str(exc) or "Could not read previous-boot observation."
    return _WorkspaceContext(workspace, observation, workspace_error, observation_error)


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


def run_gui(workspace_first: bool = False, *, live_first: bool = False,
            previous_first: bool = False, tty_first: bool = False) -> int:
    try:
        gtk, glib = _load_toolkit()
        ready, _ = gtk.init_check([])
        if not ready:
            raise RuntimeError("display unavailable")
    except (ImportError, RuntimeError, ValueError) as exc:
        print(f"TermRecall GUI is unavailable ({exc}). Use termrecall restore in a terminal.", file=sys.stderr)
        return 3

    from termrecall.gui_capture import CaptureController

    picker = Picker(gtk, glib, CaptureController, workspace_first, live_first=live_first,
                    previous_first=previous_first, tty_first=tty_first)
    picker.window.show_all()
    picker.refresh()
    gtk.main()
    return 0


def _tty_device_label(tty):
    device = tty & 0xFFFFFFFF  # /proc reports a signed 32-bit device number.
    return f"{os.major(device)}:{os.minor(device)}"


def _previous_rows(snapshot):
    if snapshot is None:
        return
    for row in snapshot.rows:
        yield (f"previous-agent:{row.pid}-{row.start_time}",
               row.tool, row.origin.label, str(row.attachment), str(row.pid))
    for row in snapshot.tty_rows or ():
        tty = _tty_device_label(row.tty)
        if row.foreground_pgid is None:
            foreground = "Foreground unconfirmed at capture"
        else:
            members = ", ".join(f"{member.name} (old PID {member.pid})" for member in row.foreground_members)
            foreground = f"Old PGID {row.foreground_pgid}: {members}"
        yield (f"previous-tty:{row.session_id}:{tty}", "Controlling TTY", tty,
               foreground, f"Old SID {row.session_id}")


class Picker:
    def __init__(self, gtk, glib, capture_factory, workspace_first=False, *, live_first=False,
                 previous_first=False, tty_first=False):
        self.gtk, self.glib = gtk, glib
        self.capture_factory = capture_factory
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="termrecall-gui")
        self.closed = False
        self.history = ()
        self.live_jobs = ()
        self.tty_sessions = None
        self.previous_snapshot = None
        self.workspace = None
        self.workspace_error = None
        self.selected = set()
        self.visible_ids = set()
        self.total_rows = 0
        self.retry_id = None
        self.alternate_retries = {}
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
        self.tty_source = gtk.RadioButton.new_with_label_from_widget(self.history_source, "TTY inventory")
        self.previous_source = gtk.RadioButton.new_with_label_from_widget(self.history_source, "Previous boot")
        for button, description in (
            (self.history_source, "Reopen conversations from local coding agent history"),
            (self.live_source, "See detected open Bash tabs without restoring anything"),
            (self.tty_source, "Read-only Linux controlling TTYs; not terminal tabs or recovery items"),
            (self.previous_source, "Inspect the last automatically observed agents and controlling TTYs from an earlier boot"),
            (self.capture_source, "Recover captured terminal tabs and their working directories"),
        ):
            button.set_mode(False)
            button.set_tooltip_text(description)
            self.sources.pack_start(button, False, False, 0)
        if tty_first:
            self.tty_source.set_active(True)
        elif previous_first:
            self.previous_source.set_active(True)
        elif live_first:
            self.live_source.set_active(True)
        elif workspace_first:
            self.capture_source.set_active(True)
        controls.pack_start(self.sources, False, False, 0)
        self.search = gtk.SearchEntry()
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
        table.connect("query-tooltip", self.query_tty_tooltip)
        self.table = table
        scroll = gtk.ScrolledWindow(shadow_type=gtk.ShadowType.IN)
        scroll.add(table)
        self.results = gtk.Stack(transition_type=gtk.StackTransitionType.NONE)
        self.results.add_named(scroll, "rows")
        self.empty = gtk.Label(xalign=0.5, yalign=0.5, wrap=True, margin=20)
        self.empty.get_style_context().add_class("dim-label")
        self.results.add_named(self.empty, "empty")
        results_area = gtk.Paned(orientation=gtk.Orientation.HORIZONTAL, wide_handle=True)
        results_area.pack1(self.results, resize=True, shrink=False)
        self.workspace_context_panel = gtk.Box(orientation=gtk.Orientation.VERTICAL, spacing=8, margin_start=8)
        self.workspace_context_panel.set_size_request(245, -1)
        self.workspace_context_panel.set_no_show_all(True)
        self.workspace_context_panel.pack_start(gtk.Label(label="Last seen · Previous boot", xalign=0), False, False, 0)
        self.workspace_observation_status = gtk.Label(xalign=0, wrap=True, max_width_chars=32)
        self.workspace_context_panel.pack_start(self.workspace_observation_status, False, False, 0)
        self.workspace_observation = gtk.TextView(editable=False, cursor_visible=False, wrap_mode=gtk.WrapMode.WORD_CHAR)
        self.workspace_observation.get_accessible().set_name("Read-only previous-boot observations")
        observation_scroll = gtk.ScrolledWindow(shadow_type=gtk.ShadowType.IN)
        observation_scroll.add(self.workspace_observation)
        self.workspace_context_panel.pack_start(observation_scroll, True, True, 0)
        self.open_previous = gtk.Button(label="Inspect previous boot…")
        self.open_previous.connect("clicked", lambda *_: self.previous_source.set_active(True))
        self.workspace_context_panel.pack_start(self.open_previous, False, False, 0)
        for child in self.workspace_context_panel.get_children():
            child.show_all()
        results_area.pack2(self.workspace_context_panel, resize=False, shrink=False)
        content.pack_start(results_area, True, True, 0)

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
        self.alternate = gtk.Button(label="Preview alternate terminal…")
        self.alternate.set_no_show_all(True)
        self.alternate.set_tooltip_text("Preview one captured tab when its recorded terminal launcher is missing")
        self.alternate.connect("clicked", self.preview_alternate)
        footer.pack_end(self.alternate, False, False, 0)
        self.open_alternate = gtk.Button(label="Review alternate launch…")
        self.open_alternate.set_no_show_all(True)
        self.open_alternate.connect("clicked", self.review_alternate)
        footer.pack_end(self.open_alternate, False, False, 0)
        self.retry = gtk.Button(label="Retry Remaining…")
        self.retry.set_no_show_all(True)
        self.retry.connect("clicked", self.review_retry)
        footer.pack_end(self.retry, False, False, 0)
        self.history_source.connect("toggled", self.change_source)
        self.capture_source.connect("toggled", self.change_source)
        self.live_source.connect("toggled", self.change_source)
        self.tty_source.connect("toggled", self.change_source)
        self.previous_source.connect("toggled", self.change_source)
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

    @property
    def tty_inventory(self):
        return self.tty_source.get_active()

    @property
    def previous(self):
        return self.previous_source.get_active()

    @property
    def read_only(self):
        return self.live or self.previous or self.tty_inventory

    def update_search_placeholder(self):
        self.search.get_accessible().set_name(
            "Search previous boot" if self.previous
            else "Search TTY inventory" if self.tty_inventory else "Search restore items"
        )
        self.search.set_placeholder_text(
            "Search by agent, origin, TTY device, name, or old ID" if self.previous
            else "Search by session, device, name, or PID" if self.tty_inventory
            else "Search by terminal, foreground job, folder, or PID" if self.live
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
                except _READ_ERRORS as exc:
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
        self.workspace_context_panel.set_visible(self.captured)
        self.open_previous.set_sensitive(not self.busy)
        self.selection_column.set_visible(not self.read_only)
        previous_ttys = self.previous_snapshot.tty_rows if self.previous and self.previous_snapshot else None
        self.table.set_has_tooltip(self.tty_inventory or bool(previous_ttys))
        self.data_columns[1].set_expand(not self.tty_inventory)
        if previous_ttys:
            titles = ("Agent or TTY", "Origin or device (major:minor)", "TTY attachment or foreground", "Old PID or SID")
        elif self.previous:
            titles = ("Agent", "Observed origin", "TTY at capture", "Old PID")
        elif self.tty_inventory:
            titles = ("Session ID", "Device (major:minor)", "Visible foreground members", None)
        elif self.live:
            titles = ("Terminal", "Foreground job", "Folder", "Shell PID")
        else:
            titles = ("Tool", "Conversation or action", "Folder", "Last activity")
        for column, title in zip(self.data_columns, titles, strict=True):
            column.set_visible(title is not None)
            if title is not None:
                column.set_title(title)
        self.restore.set_visible(not self.read_only)
        self.clear.set_visible(not self.read_only)
        self.restore.set_sensitive(not self.busy and not self.read_only and bool(self.selected))
        self.alternate.set_visible(self.captured)
        self.alternate.set_sensitive(not self.busy and self.captured and self.workspace is not None
                                     and len(self.selected) == 1)
        selection = self.alternate_selection()
        retry = selection is not None and selection[1].fallback_retry_attempt_id is not None
        self.open_alternate.set_label("Retry alternate launch…" if retry else "Review alternate launch…")
        self.open_alternate.set_visible(self.captured)
        self.open_alternate.set_sensitive(not self.busy and selection is not None)
        self.retry.set_sensitive(not self.busy)
        self.retry.set_visible(self.captured and self.retry_id is not None)
        self.select_visible.set_visible(self.captured)
        self.select_visible.set_sensitive(not self.busy and bool(self.visible_ids - self.selected))
        self.clear.set_sensitive(not self.busy and bool(self.selected))
        selected = len(self.selected)
        hidden = selected - len(self.selected & self.visible_ids)
        shown = len(self.visible_ids)
        count = f"{shown} shown" if shown == self.total_rows else f"{shown} of {self.total_rows} shown"
        self.count.set_text(count if self.read_only else
                            f"{count} · {selected} selected" + (f" ({hidden} hidden)" if hidden else ""))
        self.spinner.set_visible(self.busy)
        if self.busy:
            self.spinner.start()
        else:
            self.spinner.stop()
        if self.search.get_text().strip() and self.total_rows:
            empty = "No matches. Change or clear the search to see more."
        elif self.previous:
            if self.previous_snapshot is None:
                empty = "No automatic observation from an earlier boot."
            elif previous_ttys == ():
                empty = "No supported agent processes or controlling TTY sessions were visible in this sample."
            else:
                empty = "No supported agent processes were visible in this sample."
        elif self.tty_inventory:
            empty = ("TTY inventory unavailable." if self.tty_sessions is None
                     else "No controlling TTY sessions visible.")
        elif self.live:
            empty = "No supported open Bash tabs detected. Other shells and terminal emulators may not appear."
        elif self.captured:
            empty = ("Captured workspace unavailable." if self.workspace_error is not None else
                     "No captured tabs to reopen. Previous-boot observations are shown separately.")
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
        if self.previous:
            from termrecall.agent_snapshot import previous_boot_observation

            self.previous_snapshot = None
            self.submit_job(previous_boot_observation, self.set_previous_snapshot, "Reading previous-boot observation…")
        elif self.tty_inventory:
            from termrecall.tty_inventory import live_tty_sessions

            self.tty_sessions = None
            self.submit_job(live_tty_sessions, self.set_tty_sessions, "Scanning controlling TTY sessions…")
        elif self.live:
            from termrecall.live_jobs import live_terminal_jobs

            self.live_jobs = ()
            self.submit_job(live_terminal_jobs, self.set_live_jobs, "Scanning open Bash tabs and foreground jobs…")
        elif self.captured:
            from termrecall.agent_snapshot import previous_boot_observation

            self.workspace = None
            self.workspace_error = None
            self.workspace_observation.get_buffer().set_text("")
            self.workspace_observation_status.set_text("Reading previous-boot observation…")
            self.submit_job(lambda: _load_workspace_context(self.capture_factory, previous_boot_observation),
                            self.set_workspace_context, "Reading captured workspace and previous boot…")
        else:
            self.history = ()
            self.submit_job(lambda: candidates_from_timestamp(Path.home()), self.set_history, "Reading saved conversations…")

    def set_previous_snapshot(self, snapshot):
        self.previous_snapshot = snapshot
        if snapshot is None:
            status = "Enable automatic observations to record future boots."
        else:
            status = f"Observed {snapshot.observed_at.isoformat(timespec='seconds')}. Not live or resumable."
            if snapshot.tty_rows is None:
                status += " Controlling TTY sessions were not recorded in this observation."
            elif not snapshot.tty_rows:
                status += " No controlling TTY sessions were visible in this observation."
            else:
                status += " Controlling TTYs at capture: host unknown; not terminal tabs or recovery items."
        self.status.set_text(status)
        self.render_rows()

    def set_tty_sessions(self, rows):
        self.tty_sessions = rows
        self.status.set_text("Read-only scan of visible controlling TTYs. Not terminal tabs or recovery items.")
        self.render_rows()

    def set_live_jobs(self, rows):
        self.live_jobs = rows
        self.status.set_text("Foreground process names at scan time. Refresh to update. Yakuake is live-only.")
        self.render_rows()

    def set_workspace_context(self, context):
        snapshot = context.observation
        details = []
        if context.observation_error is not None:
            observation_status = "Previous-boot observation unavailable."
            details.append(context.observation_error)
        elif snapshot is None:
            observation_status = "No automatic observation from an earlier boot."
            details.append("Enable automatic observations to record future boots.")
        else:
            observation_status = f"Observed {snapshot.observed_at.isoformat(timespec='seconds')}. Read-only, not resumable."
            for key, name, origin, attachment, identity in _previous_rows(snapshot):
                if key.startswith("previous-agent:"):
                    identity = f"Old PID {identity}"
                details.append(f"{name} · {origin} · {identity}\n{attachment}")
            if not details:
                details.append("No supported agents or controlling TTYs were recorded in this sample.")
            if snapshot.tty_rows is None:
                details.append("Controlling TTYs were not recorded in this observation.")
        self.workspace_observation_status.set_text(observation_status)
        self.workspace_observation.get_buffer().set_text("\n\n".join(details))
        self.workspace_error = context.workspace_error
        if context.workspace_error is not None:
            self.workspace = None
            self.retry_id = None
            self.status.set_text(f"Could not read captured workspace: {context.workspace_error}")
            self.render_rows()
        else:
            self.set_workspace(context.workspace)

    def set_workspace(self, workspace):
        if self.workspace is not None and workspace is not None and self.workspace.workspace_id != workspace.workspace_id:
            self.retry_id = None
        self.workspace = workspace
        if workspace is None:
            self.alternate_retries.clear()
        else:
            self.alternate_retries = {
                (workspace.workspace_id, item.item_id): retry
                for item in workspace.items
                if (retry := self.alternate_retries.get((workspace.workspace_id, item.item_id))) is not None
                and retry[1] == item.fallback_retry_attempt_id
            }
        self.workspace_error = None
        if workspace is None or not workspace.items:
            self.retry_id = None
        self.status.set_text("Select captured tabs to review what can be reopened." if workspace and workspace.items else "")
        self.render_rows()

    def set_history(self, history):
        self.history = history
        self.status.set_text("Choose conversations to resume in a terminal." if history else "")
        self.render_rows()

    def render_rows(self):
        if self.closed:
            return
        if self.previous:
            self.render_previous_rows()
            return
        if self.tty_inventory:
            self.render_tty_rows()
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
            tool = {"pi": "Pi", "omp": "Oh My Pi", "codex": "Codex", "opencode": "OpenCode", "hermes": "Hermes"}.get(row.tool, row.tool)
            if row.store != "default":
                tool += f" ({row.store})"
            self.model.append((
                row.item_id in self.selected, tool, row.display_name,
                row.cwd, relative_time(row.last_activity), row.item_id,
            ))
        self.update_controls()

    def render_previous_rows(self):
        rows = tuple(_previous_rows(self.previous_snapshot))
        query = self.search.get_text().casefold().split()
        self.total_rows = len(rows)
        self.visible_ids.clear()
        self.model.clear()
        for key, *values in rows:
            if all(term in " ".join(values).casefold() for term in query):
                self.visible_ids.add(key)
                self.model.append((False, *values, key))
        self.update_controls()

    def render_tty_rows(self):
        rows = self.tty_sessions or ()
        query = self.search.get_text().casefold().split()
        self.total_rows = len(rows)
        self.visible_ids.clear()
        self.model.clear()
        for row in rows:
            sid = str(row.session_id)
            tty = _tty_device_label(row.tty)
            foreground = (
                ", ".join(f"{member.name} (PID {member.pid})" for member in row.foreground_members)
                if row.foreground_pgid is not None else "Foreground unconfirmed"
            )
            if not all(term in f"{sid} {tty} {foreground}".casefold() for term in query):
                continue
            key = f"{sid}:{tty}"
            self.visible_ids.add(key)
            self.model.append((False, sid, tty, foreground, "", key))
        self.update_controls()

    def query_tty_tooltip(self, table, x, y, keyboard_mode, tooltip):
        if not (self.tty_inventory or self.previous):
            return False
        found, _, _, model, path, iterator = table.get_tooltip_context(x, y, keyboard_mode)
        if not found or (self.previous and not model.get_value(iterator, 5).startswith("previous-tty:")):
            return False
        tooltip.set_text(model.get_value(iterator, 3))
        table.set_tooltip_row(tooltip, path)
        return True

    def render_live_rows(self):
        query = self.search.get_text().casefold().split()
        self.total_rows = len(self.live_jobs)
        self.visible_ids.clear()
        self.model.clear()
        for row in self.live_jobs:
            shell = row.shell
            pid = str(shell.identity.pid)
            haystack = f"{shell.adapter} {pid} {shell.cwd} {row.foreground}".casefold()
            if not all(term in haystack for term in query):
                continue
            self.visible_ids.add(shell.shell_id)
            self.model.append((False, shell.adapter, row.foreground, shell.cwd, pid, shell.shell_id))
        self.update_controls()

    def select_shown(self, *_):
        if not self.busy and not self.read_only:
            self.selected.update(self.visible_ids)
            for row in self.model:
                row[0] = True
            self.update_controls()

    def clear_selection(self, *_):
        if not self.busy and not self.read_only:
            self.selected.clear()
            for row in self.model:
                row[0] = False
            self.update_controls()

    def toggle_row(self, _, path):
        if self.busy or self.read_only:
            return
        row = self.model[path]
        row[0] = not row[0]
        if row[0]:
            self.selected.add(row[5])
        else:
            self.selected.discard(row[5])
        self.update_controls()

    def review(self, *_):
        if self.busy or self.read_only:
            return
        if self.captured:
            if self.workspace is None:
                return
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

    def alternate_selection(self):
        if not self.captured or self.workspace is None or len(self.selected) != 1:
            return None
        workspace_id = self.workspace.workspace_id
        item_id = next(iter(self.selected))
        item = next((item for item in self.workspace.items if item.item_id == item_id), None)
        if workspace_id is not None and item is not None:
            return workspace_id, item
        return None

    def preview_alternate(self, *_):
        selection = self.alternate_selection()
        if self.busy or selection is None:
            return
        workspace_id, item = selection
        item_id = item.item_id
        choice = self.choose_alternate(item)
        if choice is None or self.closed:
            return
        target, action = choice
        self.submit_job(
            lambda: self.capture_factory().preview_alternate(
                workspace_id, item_id, target, action, item.fallback_retry_attempt_id,
            ),
            self.show_alternate_preview, "Checking alternate terminal…",
        )

    def choose_alternate(self, item, *, launch=False):
        from termrecall.adapters.registry import SUPPORTED_ADAPTERS
        from termrecall.protocol import RestoreFallbackAction

        dialog, content = (
            self.dialog("Choose an alternate launch", "Review")
            if launch else self.dialog("Preview alternate terminal", "Preview")
        )
        content.pack_start(self.gtk.Label(
            label=("Choose a terminal and action for the captured tab."
                   if launch else "An alternate is available for preview when the recorded launcher is missing."),
            xalign=0, wrap=True,
        ), False, False, 0)
        terminal = self.gtk.ComboBoxText()
        terminal.get_accessible().set_name("Alternate terminal")
        content.pack_start(self.gtk.Label(label="Alternate terminal", xalign=0), False, False, 0)
        for adapter in sorted(SUPPORTED_ADAPTERS):
            terminal.append(adapter, adapter)
        content.pack_start(terminal, False, False, 0)

        action = self.gtk.ComboBoxText()
        action_label = "Action to review" if launch else "Action to preview"
        action.get_accessible().set_name(action_label)
        content.pack_start(self.gtk.Label(label=action_label, xalign=0), False, False, 0)
        action.append(RestoreFallbackAction.DIRECTORY_ONLY.value, "Open directory only")
        if item.bound_session_id and not item.directory_warning:
            action.append(RestoreFallbackAction.RESUME_BOUND.value, "Resume exact captured conversation")
        if not launch:
            action.set_active(0)
        content.pack_start(action, False, False, 0)
        dialog.set_response_sensitive(self.gtk.ResponseType.OK, False)

        def choice_changed(*_):
            dialog.set_response_sensitive(
                self.gtk.ResponseType.OK,
                terminal.get_active_id() is not None and action.get_active_id() is not None,
            )

        terminal.connect("changed", choice_changed)
        if launch:
            action.connect("changed", choice_changed)
        dialog.show_all()
        accepted = dialog.run() == self.gtk.ResponseType.OK
        target = terminal.get_active_id()
        action_id = action.get_active_id()
        dialog.destroy()
        if accepted and target is not None and action_id is not None:
            return target, RestoreFallbackAction(action_id)
        return None

    @staticmethod
    def alternate_preview_rows(preview):
        conversation = preview.conversation
        action = (f"Resume {conversation.tool} {conversation.session_id}" if conversation is not None
                  else "Open directory only")
        rows = [
            ("Recorded terminal", preview.recorded_adapter),
            ("Alternate terminal", preview.target_adapter),
            (action, preview.effective_cwd),
        ]
        if preview.directory_warning:
            rows.append(("Directory warning", preview.directory_warning))
        return rows

    def show_alternate_preview(self, preview):
        self.show_text("Alternate terminal preview", self.alternate_preview_rows(preview))
        self.status.set_text("Preview complete. No terminal launched.")

    def review_alternate(self, *_):
        selection = self.alternate_selection()
        if self.busy or self.closed or selection is None:
            return
        workspace_id, item = selection
        retry = self.alternate_retries.get((workspace_id, item.item_id))
        attempt_id = item.fallback_retry_attempt_id
        uncertain = attempt_id is not None and item.uncertain_attempt_id == attempt_id
        if retry is None:
            choice = self.choose_alternate(item, launch=True)
            if choice is None or self.closed:
                return
            target, action = choice
        else:
            previous, attempt_id, uncertain = retry
            target, action = previous.target_adapter, previous.action

        def review(preview):
            if self.closed:
                return
            if uncertain and not self.show_text(
                "Previous launch may already be open",
                (("Check your open terminals before retrying.", target),),
                "I checked my terminals",
            ):
                return
            if self.closed or not self.show_text(
                "Review alternate terminal launch",
                self.alternate_preview_rows(preview),
                "Launch alternate terminal",
            ) or self.closed:
                return
            self.submit_job(
                lambda: self.capture_factory().execute_alternate(preview, confirm_uncertain=uncertain),
                lambda result: self.alternate_completed(preview, result),
                "Launching the reviewed action…",
            )

        self.submit_job(
            lambda: self.capture_factory().preview_alternate(
                workspace_id, item.item_id, target, action, attempt_id,
            ),
            review, "Checking alternate terminal…",
        )

    def alternate_completed(self, preview, result):
        outcome, = result.outcomes
        key = (preview.workspace_id, preview.item_id)
        if preview.item_id in result.remaining_item_ids:
            uncertain = outcome.kind.value == "uncertain"
            self.alternate_retries[key] = (preview, result.attempt_id, uncertain)
            if self.workspace is not None and self.workspace.workspace_id == preview.workspace_id:
                self.workspace = replace(self.workspace, items=tuple(
                    replace(
                        item, fallback_retry_attempt_id=result.attempt_id, launch_uncertain=uncertain,
                        uncertain_attempt_id=result.attempt_id if uncertain else None,
                    ) if item.item_id == preview.item_id else item
                    for item in self.workspace.items
                ))
            guidance = (
                "Check your open terminals, then use Retry alternate launch."
                if uncertain else "Use Retry alternate launch to review another attempt."
            )
        else:
            self.alternate_retries.pop(key, None)
            self.selected.discard(preview.item_id)
            if self.workspace is not None and self.workspace.workspace_id == preview.workspace_id:
                remaining = tuple(item for item in self.workspace.items if item.item_id != preview.item_id)
                self.set_workspace(replace(self.workspace, items=remaining))
            guidance = "Alternate terminal restore finished."
        self.show_outcomes(result.outcomes)
        self.update_controls()
        self.status.set_text(guidance)

    def review_retry(self, *_):
        if self.busy or not self.captured or self.retry_id is None:
            return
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

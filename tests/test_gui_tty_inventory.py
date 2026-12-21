# SPDX-License-Identifier: GPL-3.0-or-later
from datetime import datetime, timezone
from io import StringIO
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from termrecall.agent_inventory import AgentInstance, OriginEvidence, TerminalAttachment
from termrecall.agent_snapshot import AgentSnapshot
from termrecall.gui import Picker, _load_toolkit
from termrecall.tty_inventory import TTYForegroundMember, TTYSession


class TTYInventoryLaunchTests(unittest.TestCase):
    def test_cli_opens_tty_inventory_directly(self):
        from termrecall.cli import run

        with patch('termrecall.gui.run_gui', return_value=0) as launch:
            self.assertEqual(run(['gui', '--ttys'], StringIO(), StringIO(), StringIO()), 0)
        launch.assert_called_once_with(workspace_first=False, live_first=False, tty_first=True)


class PickerTTYInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.gtk, cls.glib = _load_toolkit()
            ready, _ = cls.gtk.init_check([])
        except (ImportError, RuntimeError, ValueError) as exc:
            raise unittest.SkipTest(f"GTK unavailable: {exc}") from exc
        if not ready:
            raise unittest.SkipTest("GTK display unavailable")

    def setUp(self):
        self.capture = Mock(side_effect=AssertionError("Unexpected capture access"))
        self.scan = self.enterContext(patch("termrecall.tty_inventory.live_tty_sessions", return_value=()))
        self.picker = Picker(self.gtk, self.glib, self.capture)
        self.addCleanup(self.picker.window.destroy)
        self.picker.window.show_all()

    def finish_scan(self):
        loop = self.glib.MainLoop()
        deadline = monotonic() + 3

        def poll():
            if self.picker.busy and monotonic() < deadline:
                return self.glib.SOURCE_CONTINUE
            loop.quit()
            return self.glib.SOURCE_REMOVE

        self.glib.timeout_add(5, poll)
        loop.run()
        self.assertFalse(self.picker.busy, "Picker scan did not finish")

    def open_inventory(self):
        self.picker.tty_source.set_active(True)
        self.finish_scan()
        self.scan.assert_called_once_with()
        self.capture.assert_not_called()

    def open_previous(self, snapshot):
        observe = self.enterContext(patch("termrecall.agent_snapshot.previous_boot_observation", return_value=snapshot))
        self.picker.previous_source.set_active(True)
        self.finish_scan()
        observe.assert_called_once_with()
        return observe

    def test_visible_and_unconfirmed_foreground_are_distinct_and_searchable(self):
        self.scan.return_value = (
            TTYSession(100, 34816, 120, (
                TTYForegroundMember(121, 1210, "editor"),
                TTYForegroundMember(122, 1220, "helper"),
            )),
            TTYSession(100, -2147483648, None, ()),
        )
        self.open_inventory()
        picker = self.picker
        self.assertEqual(picker.tty_source.get_label(), "TTY inventory")
        self.assertFalse(picker.live_source.get_active())
        self.assertEqual([column.get_title() for column in picker.table.get_columns() if column.get_visible()],
                         ["Session ID", "Device (major:minor)", "Visible foreground members"])
        self.assertEqual([tuple(row)[:4] for row in picker.model], [
            (False, "100", "136:0", "editor (PID 121), helper (PID 122)"),
            (False, "100", "0:524288", "Foreground unconfirmed"),
        ])
        self.assertEqual(picker.results.get_visible_child_name(), "rows")
        self.assertEqual(picker.count.get_text(), "2 shown")
        self.assertIn("Read-only", picker.status.get_text())
        self.assertIn("Not terminal tabs or recovery items", picker.status.get_text())
        picker.table.set_cursor(self.gtk.TreePath.new_from_indices([0]))
        self.assertTrue(picker.table.emit("query-tooltip", 0, 0, True, self.gtk.Tooltip()))
        picker.search.set_text("136:0 HELPER 122")
        picker.search.emit("search-changed")  # Skip SearchEntry's debounce.
        self.assertEqual([row[2] for row in picker.model], ["136:0"])
        self.assertEqual(picker.count.get_text(), "1 of 2 shown")

    def test_successful_empty_scan(self):
        self.open_inventory()
        picker = self.picker
        self.assertEqual(picker.results.get_visible_child_name(), "empty")
        self.assertEqual(picker.empty.get_text(), "No controlling TTY sessions visible.")
        self.assertEqual(picker.count.get_text(), "0 shown")
        self.assertIn("Read-only", picker.status.get_text())

    def test_scan_error_clears_old_rows_and_is_not_reported_as_empty(self):
        self.scan.return_value = (TTYSession(100, 34816, None, ()),)
        self.open_inventory()
        picker = self.picker
        for error in (OSError("scan failed"), NotImplementedError("inventory currently requires Linux")):
            with self.subTest(error=error):
                self.scan.side_effect = error
                picker.reload.clicked()
                self.finish_scan()
                self.assertEqual(len(picker.model), 0)
                self.assertEqual(picker.results.get_visible_child_name(), "empty")
                self.assertEqual(picker.empty.get_text(), "TTY inventory unavailable.")
                self.assertEqual(picker.status.get_text(), str(error))
        self.assertEqual(self.scan.call_count, 3)

    def test_source_has_no_restore_selection_or_actions(self):
        picker = self.picker
        picker.selected.add("old-history-selection")
        picker.retry_id = "old-attempt"
        self.scan.return_value = (TTYSession(100, 34816, None, ()),)
        self.open_inventory()
        self.assertTrue(picker.read_only)
        for control in (picker.selection_column, picker.select_visible, picker.clear, picker.restore, picker.retry):
            self.assertFalse(control.get_visible())
        self.assertEqual(picker.selected, set())
        with patch.object(picker, "show_text", side_effect=AssertionError("Unexpected restore dialog")):
            picker.table.row_activated(self.gtk.TreePath.new_from_indices([0]), picker.data_columns[0])
            picker.select_visible.clicked()
            picker.restore.clicked()
            picker.retry.clicked()
        self.assertEqual(picker.selected, set())
        self.assertFalse(picker.model[0][0])
        self.capture.assert_not_called()

    def test_previous_boot_remains_a_separate_source(self):
        self.open_inventory()
        picker = self.picker
        self.open_previous(None)
        self.scan.assert_called_once_with()
        self.assertFalse(picker.tty_source.get_active())
        self.assertEqual([column.get_title() for column in picker.table.get_columns() if column.get_visible()],
                         ["Agent", "Observed origin", "TTY at capture", "Old PID"])
        self.assertEqual(picker.empty.get_text(), "No automatic observation from an earlier boot.")

    def test_previous_boot_shows_both_row_types_with_old_ids_and_search(self):
        agent = AgentInstance(100, 1000, "pi", OriginEvidence(terminal="kitty"), TerminalAttachment.FOREGROUND)
        ttys = (
            TTYSession(100, 34816, 120, (TTYForegroundMember(100, 1000, "pi"),
                                         TTYForegroundMember(122, 1220, "editor"))),
            TTYSession(100, -2147483648, None, ()),
        )
        self.scan.return_value = ttys  # Reuse the same numeric IDs in the live source.
        self.open_inventory()
        picker = self.picker
        live_ids = set(picker.visible_ids)
        self.open_previous(AgentSnapshot("old-boot", datetime(2026, 1, 2, 3, 4, tzinfo=timezone.utc), (agent,), ttys))
        self.assertEqual([column.get_title() for column in picker.table.get_columns() if column.get_visible()],
                         ["Agent or TTY", "Origin or device (major:minor)", "TTY attachment or foreground", "Old PID or SID"])
        self.assertEqual([tuple(row)[:5] for row in picker.model], [
            (False, "pi", "Terminal ancestry (kitty); owner unverified", "TTY foreground", "100"),
            (False, "Controlling TTY", "136:0", "Old PGID 120: pi (old PID 100), editor (old PID 122)", "Old SID 100"),
            (False, "Controlling TTY", "0:524288", "Foreground unconfirmed at capture", "Old SID 100"),
        ])
        self.assertTrue(live_ids.isdisjoint(picker.visible_ids))
        self.assertEqual(picker.count.get_text(), "3 shown")
        self.assertIn("Observed 2026-01-02T03:04:00+00:00. Not live or resumable.", picker.status.get_text())
        self.assertIn("host unknown; not terminal tabs or recovery items", picker.status.get_text())
        for index, has_tooltip in ((0, False), (1, True)):
            picker.table.set_cursor(self.gtk.TreePath.new_from_indices([index]))
            self.assertEqual(picker.table.emit("query-tooltip", 0, 0, True, self.gtk.Tooltip()), has_tooltip)

        for query, expected, count in (
            ("KITTY 100", ["pi"], "1 of 3 shown"),
            ("136:0 EDITOR 122 SID 100 PGID 120", ["Controlling TTY"], "1 of 3 shown"),
            ("0:524288 UNCONFIRMED", ["Controlling TTY"], "1 of 3 shown"),
            ("missing", [], "0 of 3 shown"),
        ):
            with self.subTest(query=query):
                picker.search.set_text(query)
                picker.search.emit("search-changed")
                self.assertEqual([row[1] for row in picker.model], expected)
                self.assertEqual(picker.count.get_text(), count)
        self.assertEqual(picker.results.get_visible_child_name(), "empty")
        self.assertIn("No matches", picker.empty.get_text())
        self.scan.assert_called_once_with()

    def test_previous_boot_distinguishes_legacy_from_recorded_empty_ttys(self):
        observed_at = datetime(2026, 1, 2, tzinfo=timezone.utc)
        observe = self.open_previous(AgentSnapshot("old-boot", observed_at, ()))
        picker = self.picker
        self.assertIn("Controlling TTY sessions were not recorded", picker.status.get_text())
        self.assertEqual(picker.empty.get_text(), "No supported agent processes were visible in this sample.")
        observe.return_value = AgentSnapshot("old-boot", observed_at, (), ())
        picker.reload.clicked()
        self.finish_scan()
        self.assertIn("No controlling TTY sessions were visible", picker.status.get_text())
        self.assertEqual(picker.empty.get_text(),
                         "No supported agent processes or controlling TTY sessions were visible in this sample.")
        self.assertEqual(picker.count.get_text(), "0 shown")
        self.assertEqual(picker.results.get_visible_child_name(), "empty")
        self.assertEqual(observe.call_count, 2)
        self.scan.assert_not_called()

    def test_previous_boot_tty_only_snapshot_cannot_restore_or_scan_live(self):
        picker = self.picker
        picker.selected.add("old-history-selection")
        picker.retry_id = "old-attempt"
        live_agents = self.enterContext(patch("termrecall.agent_snapshot.live_agent_instances"))
        live_ttys = self.enterContext(patch("termrecall.agent_snapshot.live_tty_sessions"))
        observe = self.open_previous(AgentSnapshot("old-boot", datetime(2026, 1, 2, tzinfo=timezone.utc), (),
                                                   (TTYSession(100, 34816, None, ()),)))
        self.assertTrue(picker.read_only)
        self.assertEqual(picker.results.get_visible_child_name(), "rows")
        self.assertEqual(picker.count.get_text(), "1 shown")
        self.assertEqual(picker.model[0][1], "Controlling TTY")
        for control in (picker.selection_column, picker.select_visible, picker.clear, picker.restore, picker.retry):
            self.assertFalse(control.get_visible())
        with (patch.object(picker, "show_text") as dialog,
              patch("termrecall.smart_restore.prepare_history") as prepare,
              patch("termrecall.smart_restore.launch_history") as launch):
            picker.table.row_activated(self.gtk.TreePath.new_from_indices([0]), picker.data_columns[0])
            picker.select_visible.clicked()
            picker.restore.clicked()
            picker.retry.clicked()
            dialog.assert_not_called()
            prepare.assert_not_called()
            launch.assert_not_called()
        self.assertEqual(picker.selected, set())
        self.assertFalse(picker.model[0][0])
        observe.return_value = None
        picker.reload.clicked()
        self.finish_scan()
        self.assertEqual(observe.call_count, 2)
        self.assertEqual(len(picker.model), 0)
        self.assertEqual(picker.empty.get_text(), "No automatic observation from an earlier boot.")
        self.scan.assert_not_called()
        live_agents.assert_not_called()
        live_ttys.assert_not_called()
        self.capture.assert_not_called()

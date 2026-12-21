# SPDX-License-Identifier: GPL-3.0-or-later
from io import StringIO
import os
from pathlib import Path
import pty
import select
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from termrecall.process_inventory import LinuxProcessProvider
from termrecall.tty_inventory import TTYForegroundMember, TTYSession, linux_tty_sessions, live_tty_sessions


class TTYInventoryTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.uid = os.getuid()

    def process(self, pid, name, *, session=100, tty=34816, group=130, foreground=130,
                parent=1, start=None):
        path = self.root / str(pid)
        path.mkdir(exist_ok=True)
        fields = ['S', str(parent), str(group), str(session), str(tty), str(foreground)]
        fields += ['0'] * 13 + [str(pid * 10 if start is None else start)]
        (path / 'stat').write_text(f'{pid} ({name}) ' + ' '.join(fields), encoding='utf-8')

    def scan(self):
        return linux_tty_sessions(self.uid, self.root)

    def test_independent_ptys_and_sessions_with_deterministic_order(self):
        self.process(414, 'second-pty', tty=34817)
        self.process(312, 'same-tty-different-session', session=200, group=310, foreground=310)
        self.process(122, 'pipeline-last')
        self.process(111, 'background', group=111)
        self.process(121, 'pipeline-first')
        self.process(200, 'no-controlling-tty', tty=0)
        self.process(201, 'invalid-session', session=0)
        self.process(202, 'invalid-session', session=-1)
        self.process(501, 'signed-tty-device', session=300, tty=-2147483648)
        expected = (
            TTYSession(100, 34816, 130, (
                TTYForegroundMember(121, 1210, 'pipeline-first'),
                TTYForegroundMember(122, 1220, 'pipeline-last'),
            )),
            TTYSession(100, 34817, 130, (TTYForegroundMember(414, 4140, 'second-pty'),)),
            TTYSession(200, 34816, 310, (TTYForegroundMember(312, 3120, 'same-tty-different-session'),)),
            TTYSession(300, -2147483648, 130, (TTYForegroundMember(501, 5010, 'signed-tty-device'),)),
        )
        pids = LinuxProcessProvider(self.uid, self.root).pids()
        for pid_order in (pids, pids[::-1]):
            with patch.object(LinuxProcessProvider, 'pids', return_value=pid_order):
                self.assertEqual(self.scan(), expected)

    def test_no_shell_or_leader_required_and_unknown_host(self):
        self.process(9, 'new-terminal-emulator', tty=0)
        self.process(121, 'editor', parent=9)
        real_open = os.open

        def stat_only(path, *args, **kwargs):
            self.assertIn(path, (self.root, '9', '121', 'stat'))
            return real_open(path, *args, **kwargs)

        with patch('termrecall.processes.os.open', side_effect=stat_only), patch.object(
            LinuxProcessProvider, 'executable', side_effect=AssertionError('unexpected executable lookup'),
        ):
            row, = self.scan()
        self.assertIsNone(row.host)
        self.assertEqual(row.foreground_members, (TTYForegroundMember(121, 1210, 'editor'),))

    def test_session_leader_in_foreground_is_a_member_not_a_shell_claim(self):
        self.process(100, 'editor', group=100, foreground=100)
        self.process(110, 'helper', group=100, foreground=100)
        row, = self.scan()
        self.assertEqual(row.foreground_pgid, 100)
        self.assertEqual([member.name for member in row.foreground_members], ['editor', 'helper'])

    def test_names_are_bounded_printable_and_nonempty(self):
        self.process(121, 'x)\n\x1b\u202e' + 'y' * 128)
        self.process(122, '   ')
        row, = self.scan()
        self.assertEqual([member.name for member in row.foreground_members], ['x)???' + 'y' * 59, '?'])

    def test_missing_nonpositive_or_disagreeing_foreground_is_unknown(self):
        self.process(121, 'worker')
        for foregrounds in ((-1, -1), (0, 0), (140, 140), (130, 140), (130, -1)):
            with self.subTest(foregrounds=foregrounds):
                self.process(121, 'worker', foreground=foregrounds[0])
                self.process(122, 'background', foreground=foregrounds[1], group=122)
                self.assertEqual(self.scan(), (TTYSession(100, 34816, None, ()),))

    def test_foreground_switch_between_passes_is_unknown_even_if_second_pass_agrees(self):
        self.process(121, 'old-foreground', group=121, foreground=121)
        self.process(122, 'new-foreground', group=122, foreground=121)

        def switch_foreground():
            self.process(121, 'old-foreground', group=121, foreground=122)
            self.process(122, 'new-foreground', group=122, foreground=122)

        self.assertEqual(self.scan_after_first_pass(switch_foreground), (TTYSession(100, 34816, None, ()),))

    def test_changed_identity_attachment_or_group_does_not_confirm_membership(self):
        self.process(121, 'stays')
        self.process(122, 'reused')
        self.process(123, 'detached')
        self.process(124, 'moved')
        self.process(125, 'changed-group')
        self.process(126, 'exited')
        self.process(127, 'new-to-group', group=127)

        def change_members():
            self.process(122, 'replacement', start=2222)
            self.process(123, 'detached', tty=0, foreground=-1)
            self.process(124, 'moved', session=124, tty=34817)
            self.process(125, 'changed-group', group=125)
            (self.root / '126' / 'stat').unlink()
            self.process(127, 'new-to-group')

        row, = self.scan_after_first_pass(change_members)
        self.assertEqual(row, TTYSession(100, 34816, 130, (TTYForegroundMember(121, 1210, 'stays'),)))

    def test_reused_only_foreground_pid_leaves_foreground_unknown(self):
        self.process(121, 'reused')
        self.process(122, 'background', group=122)
        rows = self.scan_after_first_pass(lambda: self.process(121, 'replacement', start=2222))
        self.assertEqual(rows, (TTYSession(100, 34816, None, ()),))

    def test_session_without_any_revalidated_process_is_omitted(self):
        self.process(121, 'reused')
        self.assertEqual(self.scan_after_first_pass(lambda: self.process(121, 'replacement', start=2222)), ())

    def test_inventory_root_failure_is_not_an_empty_inventory(self):
        with self.assertRaises(FileNotFoundError):
            linux_tty_sessions(self.uid, self.root / 'missing')

    @unittest.skipUnless(sys.platform == 'linux', 'requires Linux controlling TTYs')
    def test_real_pty_with_no_shell(self):
        if not os.access('/dev/ptmx', os.R_OK | os.W_OK):
            self.skipTest('PTY device unavailable')
        pid, fd = pty.fork()
        if pid == 0:
            try:
                os.execv(sys.executable, [sys.executable, '-c',
                         'import sys; print("READY", flush=True); sys.stdin.readline()'])
            finally:
                os._exit(127)
        try:
            self.assertTrue(select.select([fd], [], [], 5)[0], 'PTY child did not signal readiness')
            self.assertIn(b'READY', os.read(fd, 1024))
            row, = (row for row in live_tty_sessions() if row.session_id == pid)
            self.assertEqual(row.foreground_pgid, pid)
            self.assertEqual([member.pid for member in row.foreground_members], [pid])
        finally:
            os.close(fd)
            os.waitpid(pid, 0)

    def test_live_entry_point_rejects_other_platforms(self):
        with patch('termrecall.tty_inventory.sys.platform', 'freebsd'):
            with self.assertRaises(NotImplementedError):
                live_tty_sessions()

    def test_live_entry_point_dispatches_to_darwin(self):
        expected = (TTYSession(100, (16 << 24) | 7, 100, (TTYForegroundMember(100, 5000, 'zsh'),)),)
        with patch('termrecall.tty_inventory.sys.platform', 'darwin'), patch(
            'termrecall.tty_inventory.darwin_tty_sessions', return_value=expected,
        ) as darwin_scan:
            self.assertEqual(live_tty_sessions(), expected)
        darwin_scan.assert_called_once_with()

    def test_cli_distinguishes_unconfirmed_from_visible_foreground(self):
        from termrecall.cli import run

        rows = (TTYSession(100, 34816, None, ()),
                TTYSession(200, 34817, 220, (TTYForegroundMember(222, 2220, 'editor'),)))
        stdout, stderr = StringIO(), StringIO()
        with patch('termrecall.tty_inventory.live_tty_sessions', return_value=rows):
            self.assertEqual(run(['ttys'], StringIO(), stdout, stderr), 0)
        self.assertIn('not tabs or recovery items', stdout.getvalue())
        self.assertIn('SID 100 · TTY 136:0 · foreground unconfirmed', stdout.getvalue())
        self.assertIn('SID 200 · TTY 136:1 · foreground group 220: editor (PID 222)', stdout.getvalue())
        self.assertEqual(stderr.getvalue(), '')

    def test_cli_reports_scan_errors_without_printing_an_empty_inventory(self):
        from termrecall.cli import run

        stdout, stderr = StringIO(), StringIO()
        with patch('termrecall.tty_inventory.live_tty_sessions', side_effect=OSError('scan failed')):
            self.assertNotEqual(run(['ttys'], StringIO(), stdout, stderr), 0)
        self.assertEqual(stdout.getvalue(), '')
        self.assertIn('scan failed', stderr.getvalue())

    def scan_after_first_pass(self, change):
        count = len(LinuxProcessProvider(self.uid, self.root).pids())
        original = LinuxProcessProvider.sample

        def sample(provider, pid):
            nonlocal count
            entry = original(provider, pid)
            count -= 1
            if count == 0:
                change()
            return entry

        with patch.object(LinuxProcessProvider, 'sample', sample):
            return self.scan()

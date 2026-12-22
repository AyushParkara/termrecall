# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from termrecall.live_jobs import foreground_jobs
from termrecall.model import ProcessIdentity, ShellRecord
from termrecall.processes import _read_process_entry


class ForegroundTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def process(self, pid, name, *, session=11, tty=1, group=20, foreground=20, state='S', start=None):
        path = self.root / str(pid)
        path.mkdir(exist_ok=True)
        fields = [state, '1', str(group), str(session), str(tty), str(foreground)]
        fields += ['0'] * 13 + [str(pid * 10 if start is None else start)]
        (path / 'stat').write_bytes(f'{pid} ({name}) '.encode() + ' '.join(fields).encode())

    def scan(self, *pids):
        shells = tuple(ShellRecord(f'discovered-{pid}', ProcessIdentity('boot', pid, pid * 10),
                                   'kitty', '/home/test', 0, None, None) for pid in pids)
        return tuple(row.foreground for row in foreground_jobs(shells, os.getuid(), self.root))

    def test_same_app_separate_tabs_and_excludes_background_or_wrong_tty(self):
        self.process(11, 'bash', group=11)
        self.process(12, 'bash', session=12, tty=2, group=12, foreground=21)
        self.process(20, 'pi')
        self.process(21, 'pi', session=12, tty=2, group=21, foreground=21)
        self.process(22, 'background', group=22)
        self.process(23, 'wrong-tty', tty=2)
        self.process(24, 'wrong-session', session=12)
        self.process(25, 'zombie', state='Z')
        self.assertEqual(self.scan(11, 12), ('pi', 'pi'))

    def test_pipeline_with_missing_leader_and_unusual_process_name(self):
        self.process(11, 'bash', group=11)
        self.process(21, 'pipe(é)\x1b\n')
        self.process(22, 'less')
        self.assertEqual(self.scan(11), ('pipe(é)?? + less',))

    def test_shell_foreground_does_not_report_background_bridge(self):
        self.process(11, 'bash', group=11, foreground=11)
        self.process(20, 'background', foreground=11)
        self.assertEqual(self.scan(11), ('Shell foreground',))
        self.process(21, 'termrecall-brid', group=11, foreground=11)
        self.assertEqual(self.scan(11), ('Shell foreground',))

    def test_unknown_when_foreground_unreadable_or_shell_reused(self):
        self.process(11, 'bash', group=11)
        self.assertEqual(self.scan(11), ('Unknown',))
        self.process(20, 'btop')
        self.process(11, 'bash', group=11, start=99)
        self.assertEqual(self.scan(11), ('Unknown',))

    def test_foreground_change_during_scan_is_not_misattributed(self):
        self.process(11, 'bash', group=11)
        self.process(20, 'btop')

        def sample(pid, *args, **kwargs):
            result = _read_process_entry(pid, *args, **kwargs)
            if pid == 20:
                self.process(11, 'bash', group=11, foreground=11)
            return result

        with patch('termrecall.process_inventory._read_process_entry', side_effect=sample):
            self.assertEqual(self.scan(11), ('Unknown',))

    def test_exited_process_is_not_reported(self):
        self.process(11, 'bash', group=11)
        self.process(20, 'btop')
        calls = 0

        def sample(pid, *args, **kwargs):
            nonlocal calls
            if pid == 20:
                calls += 1
                if calls > 1:
                    raise FileNotFoundError(pid)
            return _read_process_entry(pid, *args, **kwargs)

        with patch('termrecall.process_inventory._read_process_entry', side_effect=sample):
            self.assertEqual(self.scan(11), ('Unknown',))

    def test_inventory_limit_does_not_report_a_partial_job(self):
        self.process(11, 'bash', group=11)
        self.process(20, 'btop')
        self.process(21, 'less')
        with patch('termrecall.process_inventory._MAX_PROC_ENTRIES', 2):
            self.assertEqual(self.scan(11), ('Unknown',))

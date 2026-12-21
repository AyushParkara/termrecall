# SPDX-License-Identifier: GPL-3.0-or-later

import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from termrecall import cli
from termrecall.live_jobs import LiveTerminal
from termrecall.model import ProcessIdentity, ShellRecord
from termrecall.processes import discover_terminal_shells
from termrecall.protocol import StatusResponse


class LiveTerminalTests(unittest.TestCase):
    def test_live_finds_yakuake_without_enrolling_it_in_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for pid, parent, executable, tty in (
                (10, 1, 'kitty', 0), (11, 10, 'bash', 1),
                (20, 1, 'yakuake', 0), (21, 20, 'bash', 2),
                (22, 20, 'zsh', 3), (23, 20, 'bash', 0),
            ):
                entry = root / str(pid)
                entry.mkdir()
                (entry / 'exe').symlink_to('/usr/bin/' + executable)
                (entry / 'cwd').symlink_to(root)
                fields = ['S', str(parent), str(pid), str(pid), str(tty), str(pid)]
                fields += ['0'] * 13 + [str(pid * 100)]
                (entry / 'stat').write_text(f'{pid} ({executable}) ' + ' '.join(fields))
            def scan(**kw):
                return {(s.adapter, s.identity.pid) for s in discover_terminal_shells(
                    os.getuid(), 'boot', root, layout_enabled=False, **kw,
                )}
            self.assertEqual(scan(), {('kitty', 11)})
            self.assertEqual(scan(include_live_only=True), {('kitty', 11), ('yakuake', 21)})

    def test_live_command_does_not_use_service(self):
        shell = ShellRecord('discovered-yakuake', ProcessIdentity('boot', 21, 1),
                            'yakuake', '/home/example/project', 0, None, None)
        out, err = io.StringIO(), io.StringIO()
        with patch('termrecall.live_jobs.live_terminal_jobs', return_value=(LiveTerminal(shell, 'btop'),)), patch.object(
            cli, '_service_client', side_effect=AssertionError('unexpected service request'),
        ):
            self.assertEqual(cli.run(['live'], io.StringIO(), out, err), 0)
        self.assertIn('yakuake (live only) · PID 21 · /home/example/project · Foreground: btop', out.getvalue())
        self.assertEqual(err.getvalue(), '')

    def test_status_separates_scan_from_registrations_and_skips_history(self):
        out, err = io.StringIO(), io.StringIO()
        reply = StatusResponse(True, 1, 4, 4, False, False, None, 2, ())
        with patch('termrecall.processes.live_terminal_shells', return_value=()), patch.object(
            cli, '_request', return_value=reply,
        ), patch.object(cli, 'candidates_from_timestamp', side_effect=AssertionError('unexpected history scan')):
            self.assertEqual(cli._status(object(), out, err), 0)
        self.assertIn('live Bash tabs detected: 0', out.getvalue())
        self.assertIn('registered shells: 1 (Bash hook registrations', out.getvalue())
        self.assertIn('recovery items: 2', out.getvalue())

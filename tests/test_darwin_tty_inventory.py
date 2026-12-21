# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the private projection with inert responses and the real transport."""

import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from termrecall.darwin_inventory_transport import _DarwinInventoryTransportError
from termrecall.darwin_process_inventory import _DarwinInventoryDecodeError
from termrecall.darwin_tty_inventory import (
    _collect_darwin_tty_inventory,
    _DarwinTTYForegroundMember,
    _DarwinTTYInventory,
    _DarwinTTYSession,
)


_BOOT_ID = 'b0983fd7-14ca-4b22-a0e3-1b678b8a3816'


def _row(pid, **overrides):
    return {
        'pid': pid, 'parent': 1, 'pgid': 21, 'sid': 20, 'tty': [16, 7],
        'foreground_pgid': 21, 'start_us': 1700000000123456 + pid,
        'name_hex': '65646974', **overrides,
    }


@unittest.skipUnless(os.name == 'posix', 'private transport requires POSIX')
class DarwinTTYInventoryTests(unittest.TestCase):
    def collect(self, first, second, *, last_boot=_BOOT_ID):
        def wire(**payload):
            return json.dumps({'version': 1, **payload}) + '\n'

        responses = [
            ('boot-id', wire(boot_id=_BOOT_ID)),
            ('scan', wire(rows=first)),
            ('scan', wire(rows=second)),
            ('boot-id', wire(boot_id=last_boot)),
        ]
        with TemporaryDirectory(prefix='termrecall-darwin-tty-') as directory:
            helper = Path(directory) / 'inert helper'
            helper.write_text(
                f'#!{sys.executable}\n'
                'from pathlib import Path\nimport sys\n'
                'counter = Path(__file__).with_name("counter")\n'
                'index = int(counter.read_text()) if counter.exists() else 0\n'
                f'mode, response = {responses!r}[index]\n'
                'assert sys.argv[1:] == [mode]\n'
                'counter.write_text(str(index + 1))\n'
                'sys.stdout.write(response)\n',
                encoding='utf-8',
            )
            helper.chmod(0o700)
            return _collect_darwin_tty_inventory(helper)

    def test_only_members_of_consistent_foreground_group_in_same_session_and_device(self):
        rows = [
            _row(21), _row(22, pgid=22),
            _row(23, sid=19, pgid=23),
            _row(24, tty=[16, 8], pgid=24),
            _row(25, tty=None, foreground_pgid=None),
        ]
        current = [dict(row, name_hex='76696d') if row['pid'] == 21 else row for row in rows]
        self.assertEqual(self.collect(rows, current), _DarwinTTYInventory(_BOOT_ID, (
            _DarwinTTYSession(19, (16, 7), None, ()),
            _DarwinTTYSession(20, (16, 7), 21, (
                _DarwinTTYForegroundMember(21, 1700000000123477, 'vim'),
            )),
            _DarwinTTYSession(20, (16, 8), None, ()),
        )))

    def test_foreground_is_unknown_on_gaps_changes_or_conflict(self):
        leader, member = _row(21), _row(22)
        for first, second in (
            ([leader, member], [leader]),
            ([], [leader]),
            ([leader], [_row(21, start_us=1)]),
            ([leader, member], [leader, _row(22, foreground_pgid=None)]),
            ([leader, member], [leader, _row(22, foreground_pgid=22)]),
            ([leader], [_row(21, foreground_pgid=22)]),
        ):
            with self.subTest(first=first, second=second):
                self.assertEqual(self.collect(first, second).sessions, (
                    _DarwinTTYSession(20, (16, 7), None, ()),
                ))

    def test_empty_current_scan_returns_only_boot_identity(self):
        self.assertEqual(self.collect([_row(21)], []), _DarwinTTYInventory(_BOOT_ID, ()))

    def test_boot_mismatch_rejects_observations(self):
        with self.assertRaisesRegex(_DarwinInventoryTransportError, 'boot identity changed'):
            self.collect([_row(21)], [_row(21)], last_boot='0' + _BOOT_ID[1:])

    def test_invalid_scan_cannot_be_projected(self):
        with self.assertRaises(_DarwinInventoryDecodeError):
            self.collect([_row(21)], [_row(21), _row(21)])

# SPDX-License-Identifier: GPL-3.0-or-later
"""Inert Python executables only: no Darwin/native process inventory is run."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from termrecall import darwin_inventory_transport as transport
from termrecall.darwin_process_inventory import _DarwinInventoryDecodeError, _DarwinProcessRow

_BOOT_ID = 'b0983fd7-14ca-4b22-a0e3-1b678b8a3816'
_BOOT = ('{"version":1,"boot_id":"' + _BOOT_ID + '"}\n').encode('ascii')
_EMPTY = b'{"version":1,"rows":[]}\n'
_SCAN = (json.dumps({'version': 1, 'rows': [{
    'pid': 4201, 'parent': 4200, 'pgid': 4201, 'sid': 4200, 'tty': [16, 7],
    'foreground_pgid': 4201, 'start_us': 1700000000123456, 'name_hex': '65646974',
}]}, separators=(',', ':')) + '\n').encode('ascii')


@unittest.skipUnless(os.name == 'posix', 'private transport uses POSIX pipe selectors and sessions')
class DarwinInventoryTransportTests(unittest.TestCase):
    def setUp(self):
        # Fixture lifecycle cleanup only; no repository artifacts are removed.
        temporary = TemporaryDirectory(prefix='termrecall-darwin-transport-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.serial = 0

    def helper(self, body):
        self.serial += 1
        path = self.root / f'inert helper ; {self.serial}.py'
        path.write_text(
            f'#!{sys.executable}\nimport os, sys, time\n' + body + '\n', encoding='utf-8',
        )
        path.chmod(0o700)
        return path

    def emitting(self, stdout, *, stderr=b'', exitcode=0):
        return self.helper(
            f'sys.stdout.buffer.write({stdout!r})\nsys.stdout.buffer.flush()\n'
            f'sys.stderr.buffer.write({stderr!r})\nsys.stderr.buffer.flush()\n'
            f'sys.exit({exitcode})',
        )

    def test_scan_decodes_typed_rows_after_complete_success(self):
        self.assertEqual(transport._scan_processes(self.emitting(_SCAN)), (
            _DarwinProcessRow(4201, 4200, 4201, 4200, (16, 7), 4201, 1700000000123456, 'edit'),
        ))

    def test_boot_id_decodes_exact_uuid_after_complete_success(self):
        self.assertEqual(transport._read_boot_id(self.emitting(_BOOT)), _BOOT_ID)

    def test_empty_scan_is_distinct_from_transport_failure(self):
        self.assertEqual(transport._scan_processes(self.emitting(_EMPTY)), ())
        with self.assertRaises(transport._DarwinInventoryTransportError):
            transport._scan_processes(self.emitting(_EMPTY, exitcode=3))

    def test_exact_argv_closed_stdin_and_no_shell(self):
        helper = self.helper(
            'assert len(sys.argv) == 2\n'
            "assert sys.argv[1] in ('scan', 'boot-id')\n"
            "assert sys.stdin.buffer.read() == b''\n"
            f'sys.stdout.buffer.write({_EMPTY!r} if sys.argv[1] == "scan" else {_BOOT!r})',
        )
        real_popen = subprocess.Popen
        with patch.object(transport.subprocess, 'Popen', wraps=real_popen) as popen:
            self.assertEqual(transport._scan_processes(str(helper)), ())
            self.assertEqual(transport._read_boot_id(helper), _BOOT_ID)
        self.assertEqual(popen.call_count, 2)
        for call, mode in zip(popen.call_args_list, ('scan', 'boot-id')):
            self.assertEqual(call.args, ([str(helper), mode],))
            self.assertEqual(call.kwargs, {
                'stdin': subprocess.DEVNULL, 'stdout': subprocess.PIPE,
                'stderr': subprocess.PIPE, 'shell': False, 'close_fds': True,
                'start_new_session': True,
            })

    def test_relative_and_nul_paths_rejected_without_spawn(self):
        with patch.object(transport.subprocess, 'Popen') as popen:
            for path in ('helper', './helper', '', '/tmp/bad\0helper', b'/tmp/helper'):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    transport._run_helper(path, 'scan')
            popen.assert_not_called()

    def test_other_modes_rejected_without_spawn(self):
        with patch.object(transport.subprocess, 'Popen') as popen:
            for mode in ('', 'SCAN', '--scan', 'scan; true', 'boot_id', None, ['scan']):
                with self.subTest(mode=mode), self.assertRaises(ValueError):
                    transport._run_helper('/absolute/helper', mode)
            popen.assert_not_called()

    def test_invalid_deadlines_rejected_without_spawn(self):
        with patch.object(transport.subprocess, 'Popen') as popen:
            for timeout in (0, -1, True, False, float('nan'), float('inf'), -float('inf'), '2', None):
                with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                    transport._run_helper('/absolute/helper', 'scan', timeout=timeout)
            popen.assert_not_called()

    def test_spawn_failure_is_not_empty_inventory(self):
        for path in (self.root / 'missing', self.root):
            with self.subTest(path=path), self.assertRaises(transport._DarwinInventoryTransportError):
                transport._scan_processes(path)

    def test_permission_failure_is_transport_failure(self):
        helper = self.emitting(_EMPTY)
        helper.chmod(0o600)
        with self.assertRaises(transport._DarwinInventoryTransportError):
            transport._scan_processes(helper)

    def test_fragmented_response_is_collected_before_decoding(self):
        helper = self.helper(f'for byte in {_SCAN!r}:\n    os.write(1, bytes([byte]))')
        self.assertEqual(transport._scan_processes(helper)[0].pid, 4201)

    def test_stderr_is_not_mixed_into_stdout(self):
        self.assertEqual(transport._scan_processes(self.emitting(_EMPTY, stderr=b'not JSON\xff\n')), ())

    def test_invalid_complete_output_stays_a_decoder_failure(self):
        for output in (b'', _SCAN[:-1], _SCAN + b'trailing', b'not JSON\n', _BOOT):
            with self.subTest(output=output), self.assertRaises(_DarwinInventoryDecodeError):
                transport._scan_processes(self.emitting(output))

    def test_nonzero_exit_never_decodes_valid_prefix_in_either_mode(self):
        for mode, output, decode, invoke in (
            ('scan', _EMPTY, '_decode_scan', transport._scan_processes),
            ('boot-id', _BOOT, '_decode_boot_id', transport._read_boot_id),
        ):
            with self.subTest(mode=mode), patch.object(transport, decode) as decoder:
                with self.assertRaisesRegex(transport._DarwinInventoryTransportError, 'unsuccessfully'):
                    invoke(self.emitting(output, exitcode=7))
                decoder.assert_not_called()

    def test_failed_exit_does_not_signal_group_after_reaping(self):
        with patch.object(transport.os, 'killpg') as kill_group:
            with self.assertRaisesRegex(transport._DarwinInventoryTransportError, 'unsuccessfully'):
                transport._scan_processes(self.emitting(_EMPTY, exitcode=7))
            kill_group.assert_not_called()

    def test_signal_exit_never_decodes_valid_prefix(self):
        helper = self.helper(f'os.write(1, {_EMPTY!r})\nos.kill(os.getpid(), 15)')
        with patch.object(transport, '_decode_scan') as decoder:
            with self.assertRaisesRegex(transport._DarwinInventoryTransportError, 'unsuccessfully'):
                transport._scan_processes(helper)
            decoder.assert_not_called()

    def test_stdout_limits_are_inclusive_and_mode_specific(self):
        for mode, valid, limit, invoke, expected in (
            ('scan', _EMPTY, 16 * 1024 * 1024, transport._scan_processes, ()),
            ('boot-id', _BOOT, 128, transport._read_boot_id, _BOOT_ID),
        ):
            helper = self.helper(
                f'payload = b"{{" + b" " * ({limit} - {len(valid)}) + {valid[1:]!r}\n'
                'sys.stdout.buffer.write(payload)',
            )
            with self.subTest(mode=mode):
                self.assertEqual(invoke(helper, timeout=5), expected)

    def test_one_byte_stdout_overflow_never_decodes_valid_prefix(self):
        for mode, valid, limit, decode, invoke in (
            ('scan', _EMPTY, 16 * 1024 * 1024, '_decode_scan', transport._scan_processes),
            ('boot-id', _BOOT, 128, '_decode_boot_id', transport._read_boot_id),
        ):
            helper = self.helper(
                f'sys.stdout.buffer.write({valid!r} + b" " * ({limit} - {len(valid)} + 1))',
            )
            with self.subTest(mode=mode), patch.object(transport, decode) as decoder:
                with self.assertRaisesRegex(transport._DarwinInventoryTransportError, 'stdout byte limit'):
                    invoke(helper, timeout=5)
                decoder.assert_not_called()

    def test_cleanup_permission_error_never_masks_the_transport_error(self):
        # macOS can refuse killpg with EPERM once the helper's group is gone or
        # no longer signalable. Cleanup must stay best effort so the error that
        # actually explains the failure is the one the caller sees.
        helper = self.helper(
            f'sys.stdout.buffer.write({_BOOT!r} + b" " * (128 - {len(_BOOT)} + 1))',
        )
        with patch.object(transport.os, 'killpg',
                          side_effect=PermissionError(1, 'Operation not permitted')):
            with self.assertRaisesRegex(transport._DarwinInventoryTransportError, 'stdout byte limit'):
                transport._read_boot_id(helper, timeout=5)

    def test_stderr_limit_is_inclusive(self):
        helper = self.helper(f'os.write(1, {_EMPTY!r})\nsys.stderr.buffer.write(b"x" * 65536)')
        self.assertEqual(transport._scan_processes(helper), ())

    def test_stderr_one_byte_overflow_discards_valid_stdout(self):
        helper = self.helper(f'os.write(1, {_EMPTY!r})\nsys.stderr.buffer.write(b"x" * 65537)')
        with patch.object(transport, '_decode_scan') as decoder:
            with self.assertRaisesRegex(transport._DarwinInventoryTransportError, 'stderr byte limit'):
                transport._scan_processes(helper)
            decoder.assert_not_called()

    def test_both_streams_are_drained_without_pipe_deadlock(self):
        helper = self.helper(
            'for _ in range(16):\n'
            '    os.write(2, b"x" * 4096)\n'
            '    os.write(1, b" " * 4096)\n'
            f'os.write(1, {_EMPTY!r})',
        )
        self.assertEqual(transport._scan_processes(helper), ())

    def test_stderr_flood_is_bounded_during_collection(self):
        helper = self.helper(f'os.write(1, {_EMPTY!r})\nwhile True:\n    os.write(2, b"x" * 4096)')
        started = time.monotonic()
        with self.assertRaisesRegex(transport._DarwinInventoryTransportError, 'stderr byte limit'):
            transport._scan_processes(helper, timeout=2)
        self.assertLess(time.monotonic() - started, 3)

    def test_stdout_flood_is_bounded_before_helper_exit(self):
        helper = self.helper('while True:\n    os.write(1, b"x" * 4096)')
        started = time.monotonic()
        with self.assertRaisesRegex(transport._DarwinInventoryTransportError, 'stdout byte limit'):
            transport._read_boot_id(helper, timeout=2)
        self.assertLess(time.monotonic() - started, 3)

    def test_timeout_discards_valid_prefix_and_reaps_child(self):
        helper = self.helper(f'os.write(1, {_EMPTY!r})\ntime.sleep(30)')
        children = []
        real_popen = subprocess.Popen

        def record(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            children.append(process)
            return process

        started = time.monotonic()
        with patch.object(transport.subprocess, 'Popen', side_effect=record), patch.object(
            transport, '_decode_scan',
        ) as decoder:
            with self.assertRaisesRegex(transport._DarwinInventoryTransportError, 'deadline'):
                transport._scan_processes(helper, timeout=0.2)
            decoder.assert_not_called()
        self.assertLess(time.monotonic() - started, 2.5)
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].poll())
        self.assertTrue(children[0].stdout.closed)
        self.assertTrue(children[0].stderr.closed)

    def test_deadline_covers_exit_after_both_pipes_close(self):
        helper = self.helper(f'os.write(1, {_EMPTY!r})\nos.close(1)\nos.close(2)\ntime.sleep(30)')
        with self.assertRaisesRegex(transport._DarwinInventoryTransportError, 'deadline'):
            transport._scan_processes(helper, timeout=0.2)

    def test_closed_stdout_does_not_ignore_open_stderr(self):
        helper = self.helper(f'os.write(1, {_BOOT!r})\nos.close(1)\ntime.sleep(30)')
        with patch.object(transport, '_decode_boot_id') as decoder:
            with self.assertRaisesRegex(transport._DarwinInventoryTransportError, 'deadline'):
                transport._read_boot_id(helper, timeout=0.2)
            decoder.assert_not_called()

    def test_inherited_pipe_still_obeys_deadline_after_direct_child_exit(self):
        helper = self.helper(
            'child = os.fork()\n'
            'if child == 0:\n'
            '    time.sleep(30)\n'
            '    os._exit(0)\n'
            f'os.write(1, {_EMPTY!r})\nos._exit(0)',
        )
        with self.assertRaisesRegex(transport._DarwinInventoryTransportError, 'deadline'):
            transport._scan_processes(helper, timeout=0.2)

    def test_pipe_operation_failure_does_not_decode(self):
        helper = self.emitting(_EMPTY)
        with patch.object(transport.selectors.DefaultSelector, 'select', side_effect=OSError('synthetic')):
            with patch.object(transport, '_decode_scan') as decoder:
                with self.assertRaisesRegex(transport._DarwinInventoryTransportError, 'pipe operation'):
                    transport._scan_processes(helper)
                decoder.assert_not_called()

    def test_failure_messages_never_include_helper_output(self):
        marker = b'synthetic-private-label'
        with self.assertRaises(transport._DarwinInventoryTransportError) as raised:
            transport._scan_processes(self.emitting(_EMPTY, stderr=marker, exitcode=7))
        self.assertNotIn(marker.decode(), str(raised.exception))


if __name__ == '__main__':
    unittest.main()

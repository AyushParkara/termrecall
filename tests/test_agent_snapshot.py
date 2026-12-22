# SPDX-License-Identifier: GPL-3.0-or-later
from dataclasses import replace
from datetime import datetime, timezone
from io import StringIO
import json
import os
from pathlib import Path
import signal
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from termrecall.agent_inventory import AgentInstance, OriginEvidence, TerminalAttachment
from termrecall.agent_snapshot import (
    _MAX_ROWS, _MAX_TTY_MEMBERS, AgentSnapshot, InvalidObservation, automatic_path,
    collect_observation, load_observation, previous_boot_observation, save_observation,
)
from termrecall.cli import run
from termrecall.tty_inventory import TTYForegroundMember, TTYSession, linux_tty_sessions


class AgentSnapshotTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'agents-last.json'
        self.boot = 'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa'
        self.next_boot = 'bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb'
        self.row = AgentInstance(12, 345, 'omp', OriginEvidence(), TerminalAttachment.FOREGROUND)
        self.tty_rows = (
            TTYSession(99, 34816, 130, (TTYForegroundMember(131, 987, 'editor'),)),
            TTYSession(100, -2147483648, None, ()),
        )
        patcher = patch('termrecall.agent_snapshot.live_tty_sessions', return_value=self.tty_rows)
        self.tty_scan = patcher.start()
        self.addCleanup(patcher.stop)

    def save(self):
        with patch('termrecall.agent_snapshot.read_boot_id', return_value=self.boot), patch(
            'termrecall.agent_snapshot.live_agent_instances', return_value=(self.row,),
        ):
            return save_observation(self.path)

    def test_foreground_watcher_writes_through_the_existing_collector_and_handles_sigterm(self):
        handlers = {}

        def handle(signum, callback):
            old = handlers.get(signum, signal.SIG_DFL)
            handlers[signum] = callback
            return old

        def finish_tick():
            handlers[signal.SIGTERM](signal.SIGTERM, None)

        with patch('termrecall.cli.signal.signal', side_effect=handle), patch(
            'termrecall.agent_snapshot.collect_observation', side_effect=finish_tick,
        ) as collect:
            outcome = run(['agents', '--watch', '5'], StringIO(), StringIO(), StringIO())
        self.assertEqual(outcome, 0)
        collect.assert_called_once_with()
        self.assertEqual(handlers, {signal.SIGINT: signal.SIG_DFL, signal.SIGTERM: signal.SIG_DFL})

    def test_watch_rejects_incompatible_options_before_collecting(self):
        with patch('termrecall.agent_snapshot.collect_observation') as collect:
            for options in (['--watch', '0'], ['--watch', '3601'], ['--watch', '5', '--process-name', 'omp']):
                with self.subTest(options=options):
                    self.assertEqual(run(['agents', *options], StringIO(), StringIO(), StringIO()), 2)
        collect.assert_not_called()

    def test_private_round_trip_and_different_boot_is_display_only(self):
        self.assertIsNone(load_observation(self.path))
        snapshot = self.save()
        self.assertEqual(snapshot.observed_at.tzinfo, timezone.utc)
        self.assertEqual(load_observation(self.path), snapshot)
        self.assertEqual(snapshot, AgentSnapshot(self.boot, snapshot.observed_at, (self.row,)))
        self.assertIsNone(snapshot.tty_rows)
        self.tty_scan.assert_not_called()
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        output, errors = StringIO(), StringIO()
        with patch('termrecall.agent_snapshot.observation_path', return_value=self.path), patch(
            'termrecall.paths.read_boot_id', return_value='bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb',
        ), patch('termrecall.agent_inventory.live_agent_instances', side_effect=AssertionError('must not scan')):
            self.assertEqual(run(['agents', '--last'], StringIO(), output, errors), 0)
        self.assertIn('different boot; not live', output.getvalue())
        self.assertIn('not resumable sessions', output.getvalue())
        self.assertEqual(errors.getvalue(), '')

    def test_extra_process_name_round_trip(self):
        row = replace(self.row, tool='example-agent')
        with patch('termrecall.agent_snapshot.read_boot_id', return_value=self.boot), patch(
            'termrecall.agent_snapshot.live_agent_instances', return_value=(row,),
        ) as scan:
            snapshot = save_observation(self.path, extra_process_names=['example-agent'])
        scan.assert_called_once_with(extra_process_names=['example-agent'])
        self.assertEqual(load_observation(self.path), snapshot)
        self.assertEqual(snapshot.rows, (row,))

    def test_failed_scan_keeps_previous_observation(self):
        previous = self.save()
        with patch('termrecall.agent_snapshot.read_boot_id', return_value=self.boot), patch(
            'termrecall.agent_snapshot.live_agent_instances', side_effect=OSError('scan failed'),
        ):
            with self.assertRaises(OSError):
                save_observation(self.path)
        self.assertEqual(load_observation(self.path), previous)

    def test_timer_rollover_keeps_previous_boot_even_when_new_boot_is_empty(self):
        with patch('termrecall.agent_snapshot.observation_path', return_value=self.path), patch(
            'termrecall.agent_snapshot.read_boot_id', return_value=self.boot,
        ) as boot, patch('termrecall.agent_snapshot.live_agent_instances', return_value=(self.row,)) as scan:
            original = collect_observation()
            self.assertEqual(original.tty_rows, self.tty_rows)
            self.assertEqual(original.rows, (self.row,))
            self.assertEqual(load_observation(automatic_path()), original)
            self.assertEqual(automatic_path().stat().st_mode & 0o777, 0o600)
            self.assertIsNone(previous_boot_observation())
            boot.return_value = self.next_boot
            self.assertEqual(previous_boot_observation(), original)
            scan.side_effect = OSError('scan failed after login')
            with self.assertRaises(OSError):
                collect_observation()
            self.assertEqual(load_observation(automatic_path()), original)
            self.assertEqual(previous_boot_observation(), original)
            scan.side_effect = None
            scan.return_value = ()
            self.tty_scan.return_value = ()
            empty = collect_observation()
            self.assertEqual(empty.rows, ())
            self.assertEqual(empty.tty_rows, ())
            self.assertEqual(load_observation(automatic_path()), empty)
            self.assertEqual(collect_observation().tty_rows, ())
            self.assertEqual(previous_boot_observation(), original)
            self.assertEqual(load_observation(automatic_path(previous=True)), original)
            self.assertIsNone(load_observation(self.path))

    def test_collector_captures_generic_foreground_without_a_shell_or_session_leader(self):
        proc = self.path.parent / 'proc'
        process = proc / '131'
        process.mkdir(parents=True)
        fields = ['S', '1', '130', '99', '34816', '130'] + ['0'] * 13 + ['987']
        (process / 'stat').write_text('131 (editor) ' + ' '.join(fields))
        self.tty_scan.side_effect = lambda: linux_tty_sessions(os.getuid(), proc)
        with patch('termrecall.agent_snapshot.observation_path', return_value=self.path), patch(
            'termrecall.agent_snapshot.read_boot_id', return_value=self.boot,
        ), patch('termrecall.agent_snapshot.live_agent_instances', return_value=(self.row,)):
            output, errors = StringIO(), StringIO()
            self.assertEqual(run(['agents', '--collect'], StringIO(), output, errors), 0)
            self.assertEqual((output.getvalue(), errors.getvalue()), ('', ''))
            snapshot = load_observation(automatic_path())
            self.assertEqual(snapshot.rows, (self.row,))
            self.assertEqual(snapshot.tty_rows, self.tty_rows[:1])
            payload = json.loads(automatic_path().read_bytes())
        self.assertEqual(payload['version'], 2)
        self.assertEqual(payload['tty_rows'], [{
            'session_id': 99, 'tty': 34816, 'foreground_pgid': 130,
            'foreground_members': [{'pid': 131, 'start_time': 987, 'name': 'editor'}],
        }])

    def test_tty_capture_or_validation_failure_leaves_both_boot_slots_unchanged(self):
        with patch('termrecall.agent_snapshot.observation_path', return_value=self.path), patch(
            'termrecall.agent_snapshot.read_boot_id', return_value=self.boot,
        ) as boot, patch('termrecall.agent_snapshot.live_agent_instances', return_value=(self.row,)):
            collect_observation()
            boot.return_value = self.next_boot
            current = collect_observation()
            slots = automatic_path(), automatic_path(previous=True)
            before = [path.read_bytes() for path in slots]
            boot.return_value = 'cccccccc-3333-4333-8333-cccccccccccc'
            self.tty_scan.side_effect = OSError('TTY scan failed')
            with self.assertRaisesRegex(OSError, 'TTY scan failed'):
                collect_observation()
            self.assertEqual([path.read_bytes() for path in slots], before)
            self.tty_scan.side_effect = None
            invalid_member = replace(self.tty_rows[0].foreground_members[0], name='bad\x1b[1m')
            for tty_rows, error in (
                (None, 'TTY observation unavailable'),
                ((replace(self.tty_rows[0], foreground_members=(invalid_member,)),), 'invalid TTY foreground member'),
                (self.tty_rows * _MAX_ROWS, 'TTY row limit'),
                ((replace(self.tty_rows[0], foreground_members=self.tty_rows[0].foreground_members
                          * (_MAX_TTY_MEMBERS + 1)),), 'TTY foreground member limit'),
                ((replace(self.tty_rows[0], foreground_members=tuple(
                    TTYForegroundMember(pid, 987, '\U0001f642' * 64) for pid in range(1, 400)
                )),), 'observation too large'),
            ):
                with self.subTest(error=error):
                    self.tty_scan.return_value = tty_rows
                    with self.assertRaisesRegex(ValueError, error):
                        collect_observation()
                    self.assertEqual([path.read_bytes() for path in slots], before)
            self.tty_scan.return_value = self.tty_rows
            boot.side_effect = [boot.return_value, self.boot]
            with self.assertRaisesRegex(ValueError, 'boot changed during observation'):
                collect_observation()
            boot.side_effect = None
            self.assertEqual([path.read_bytes() for path in slots], before)
            self.assertEqual(previous_boot_observation(), current)

    def test_previous_boot_cli_displays_historical_ttys_without_scanning(self):
        with patch('termrecall.agent_snapshot.observation_path', return_value=self.path), patch(
            'termrecall.agent_snapshot.read_boot_id', return_value=self.boot,
        ) as boot, patch('termrecall.agent_snapshot.live_agent_instances', return_value=(self.row,)) as scan:
            snapshot = collect_observation()
            boot.return_value = self.next_boot
            scan.side_effect = AssertionError('must not scan agents')
            self.tty_scan.side_effect = AssertionError('must not scan TTYs')
            output, errors = StringIO(), StringIO()
            self.assertEqual(run(['agents', '--previous-boot'], StringIO(), output, errors), 0)
        self.assertIn(f'{snapshot.observed_at.isoformat()} (not live)', output.getvalue())
        self.assertIn('omp · PID 12', output.getvalue())
        self.assertIn('Controlling TTY sessions observed then: 2 (host unknown; not tabs or recovery items)',
                      output.getvalue())
        self.assertIn('SID 99 · TTY 136:0 · foreground group 130: editor (PID 131)', output.getvalue())
        self.assertIn('SID 100 · TTY 0:524288 · foreground unconfirmed', output.getvalue())
        self.assertEqual(errors.getvalue(), '')

    def test_v1_rollover_and_cli_distinguish_missing_tty_data_from_empty_scan(self):
        with patch('termrecall.agent_snapshot.observation_path', return_value=self.path), patch(
            'termrecall.agent_snapshot.read_boot_id', return_value=self.next_boot,
        ) as boot, patch('termrecall.agent_snapshot.live_agent_instances', return_value=()):
            current = automatic_path()
            timestamp = '2026-01-02T03:04:05+00:00'
            current.write_text(json.dumps(dict(version=1, boot_id=self.boot, observed_at=timestamp, rows=[])))
            current.chmod(0o600)
            legacy = AgentSnapshot(self.boot, datetime.fromisoformat(timestamp), ())
            self.assertEqual(load_observation(current), legacy)
            self.tty_scan.return_value = ()
            collect_observation()
            self.assertEqual(load_observation(automatic_path(previous=True)), legacy)
            self.tty_scan.side_effect = AssertionError('must not scan TTYs')
            output, errors = StringIO(), StringIO()
            self.assertEqual(run(['agents', '--previous-boot'], StringIO(), output, errors), 0)
            self.assertIn('Controlling TTY sessions were not recorded', output.getvalue())
            boot.return_value = 'cccccccc-3333-4333-8333-cccccccccccc'
            output = StringIO()
            self.assertEqual(run(['agents', '--previous-boot'], StringIO(), output, errors), 0)
            self.assertIn('Controlling TTY sessions observed then: 0', output.getvalue())
            self.assertEqual(errors.getvalue(), '')

    def test_v2_rejects_malformed_tty_payloads(self):
        self.save()  # Create a private file first.
        payload = json.loads(self.path.read_bytes())
        payload['version'] = 2
        member = dict(pid=131, start_time=987, name='editor')
        row = dict(session_id=99, tty=34816, foreground_pgid=130, foreground_members=[member])
        for label, rows in (
            ('null rows', None),
            ('too many rows', [row] * (_MAX_ROWS + 1)),
            ('bad SID', [dict(row, session_id=True)]),
            ('no TTY', [dict(row, tty=0)]),
            ('out of range TTY', [dict(row, tty=2**31)]),
            ('ownership claim', [dict(row, host='terminal')]),
            ('duplicate session key', [row, dict(row, foreground_pgid=None, foreground_members=[])]),
            ('unknown foreground with members', [dict(row, foreground_pgid=None)]),
            ('invalid foreground PGID', [dict(row, foreground_pgid=-1)]),
            ('confirmed foreground without members', [dict(row, foreground_members=[])]),
            ('too many members', [dict(row, foreground_members=[member] * (_MAX_TTY_MEMBERS + 1))]),
            ('duplicate PID across sessions', [row, dict(row, session_id=100)]),
            ('bad PID', [dict(row, foreground_members=[dict(member, pid=False)])]),
            ('bad start time', [dict(row, foreground_members=[dict(member, start_time=-1)])]),
            ('bad name', [dict(row, foreground_members=[dict(member, name='x\n')])]),
            ('oversize name', [dict(row, foreground_members=[dict(member, name='x' * 65)])]),
            ('extra metadata', [dict(row, foreground_members=[dict(member, argv=['editor'])])]),
        ):
            with self.subTest(label=label):
                self.path.write_text(json.dumps(dict(payload, tty_rows=rows)))
                with self.assertRaises(InvalidObservation):
                    load_observation(self.path)

    def test_rollover_preserves_original_bytes_and_refuses_unknown_versions(self):
        with patch('termrecall.agent_snapshot.observation_path', return_value=self.path), patch(
            'termrecall.agent_snapshot.read_boot_id', return_value=self.boot,
        ) as boot, patch('termrecall.agent_snapshot.live_agent_instances', return_value=(self.row,)), patch(
            'termrecall.agent_snapshot.live_tty_sessions', return_value=self.tty_rows,
        ):
            collect_observation()
            current = automatic_path()
            previous = automatic_path(previous=True)
            payload = json.loads(current.read_bytes())
            original = json.dumps(payload, indent=2).encode() + b'\n'
            future = b'{"version":3}'
            current.write_bytes(future)
            with self.assertRaisesRegex(ValueError, 'unsupported saved observation version: 3'):
                collect_observation()
            self.assertEqual(current.read_bytes(), future)
            current.write_bytes(original)
            boot.return_value = 'bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb'
            previous.write_bytes(future)
            previous.chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'unsupported saved observation version: 3'):
                collect_observation()
            self.assertEqual(previous.read_bytes(), future)
            self.assertEqual(current.read_bytes(), original)
            previous.write_bytes(original)
            collect_observation()
            self.assertEqual(previous.read_bytes(), original)

    def test_interrupted_rollover_leaves_old_boot_visible_and_retryable(self):
        from termrecall.agent_snapshot import atomic_write

        with patch('termrecall.agent_snapshot.observation_path', return_value=self.path), patch(
            'termrecall.agent_snapshot.read_boot_id', return_value=self.boot,
        ) as boot, patch('termrecall.agent_snapshot.live_agent_instances', return_value=(self.row,)):
            original = collect_observation()
            boot.return_value = 'bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb'

            def fail_current(path, *args):
                if path == automatic_path():
                    raise OSError('interrupted before current slot was written')
                return atomic_write(path, *args)

            with patch('termrecall.agent_snapshot.atomic_write', side_effect=fail_current):
                with self.assertRaises(OSError):
                    collect_observation()
            self.assertEqual(load_observation(automatic_path()), original)
            self.assertEqual(previous_boot_observation(), original)
            self.assertNotEqual(collect_observation().boot_id, original.boot_id)
            self.assertEqual(previous_boot_observation(), original)

    def test_corrupt_current_does_not_hide_or_replace_previous_boot(self):
        with patch('termrecall.agent_snapshot.observation_path', return_value=self.path), patch(
            'termrecall.agent_snapshot.read_boot_id', return_value=self.boot,
        ) as boot, patch('termrecall.agent_snapshot.live_agent_instances', return_value=(self.row,)):
            original = collect_observation()
            boot.return_value = 'bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb'
            collect_observation()
            automatic_path().write_text('{broken')
            self.assertEqual(previous_boot_observation(), original)
            self.assertEqual(collect_observation().boot_id, boot.return_value)
            self.assertEqual(previous_boot_observation(), original)

    def test_first_save_syncs_new_directory_entries(self):
        self.path = self.path.parent / 'new-state' / 'termrecall' / self.path.name
        real_fsync = os.fsync
        synced = []

        def record_sync(fd):
            synced.append(os.fstat(fd).st_ino)
            real_fsync(fd)

        with patch('termrecall.lifecycle_fs.os.fsync', side_effect=record_sync):
            self.save()
        self.assertEqual(synced[:2], [self.path.parents[2].stat().st_ino, self.path.parents[1].stat().st_ino])
        self.assertEqual(synced[-2:], [self.path.stat().st_ino, self.path.parent.stat().st_ino])

    def test_reject_nonregular_and_nonprivate_files(self):
        os.mkfifo(self.path, 0o600)
        with self.assertRaisesRegex(ValueError, 'not a private regular file'):
            load_observation(self.path)
        snapshot = self.path.with_name('regular.json')
        snapshot.write_text('{}')
        snapshot.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'not a private regular file'):
            load_observation(snapshot)

    def test_reject_invalid_display_label(self):
        self.save()
        data = json.loads(self.path.read_bytes())
        data['rows'][0]['origin']['host'] = '\x1b[1m'
        self.path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, 'invalid saved agent observation'):
            load_observation(self.path)

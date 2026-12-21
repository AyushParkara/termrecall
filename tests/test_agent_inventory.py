# SPDX-License-Identifier: GPL-3.0-or-later
import errno
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from termrecall.agent_inventory import OriginEvidence, TerminalAttachment, linux_agent_instances, live_agent_instances


class AgentInventoryTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def process(self, pid, parent, name, exe, *, tty=0, start=None):
        path = self.root / str(pid)
        path.mkdir()
        fields = ['S', str(parent), str(pid), str(pid), str(tty), str(pid if tty else -1)]
        fields += ['0'] * 13 + [str(pid * 10 if start is None else start)]
        (path / 'stat').write_text(f'{pid} ({name}) ' + ' '.join(fields))
        (path / 'exe').symlink_to(exe)

    def test_t3_wins_over_terminal_ancestry_and_wraps_without_a_tty(self):
        self.process(10, 1, 'kitty', '/usr/bin/kitty')
        self.process(20, 10, 'fish', '/usr/bin/fish', tty=1)
        self.process(30, 20, 'pi', '/usr/bin/node', tty=1)
        self.process(31, 20, 'omp', '/usr/bin/omp', tty=1)
        self.process(40, 20, 't3code', '/opt/T3 Code (Beta)/t3code')
        self.process(50, 40, 'worker', '/usr/bin/node')
        self.process(60, 50, 'pi', '/usr/bin/node')
        self.process(61, 50, 'omp', '/usr/bin/omp', tty=2)
        self.assertEqual([(r.pid, r.origin, r.attachment) for r in linux_agent_instances(os.getuid(), self.root)], [
            (30, OriginEvidence(None, 'kitty', True), TerminalAttachment.FOREGROUND),
            (31, OriginEvidence(None, 'kitty', True), TerminalAttachment.FOREGROUND),
            (60, OriginEvidence('T3 Code', 'kitty', True), TerminalAttachment.NONE),
            (61, OriginEvidence('T3 Code', 'kitty', True), TerminalAttachment.FOREGROUND),
        ])

    def test_unknown_for_unrecognized_executable_or_inconsistent_parent(self):
        self.process(10, 1, 't3code', '/home/test/bin/t3code')
        self.process(20, 10, 'pi', '/usr/bin/node', tty=2)
        self.process(21, 19, 'omp', '/usr/bin/omp', tty=2)
        self.process(30, 1, 't3code', '/opt/T3 Code/t3code', start=500)
        self.process(31, 30, 'pi', '/usr/bin/node')
        rows = linux_agent_instances(os.getuid(), self.root)
        self.assertEqual([r.origin for r in rows], [OriginEvidence(complete=True), OriginEvidence(), OriginEvidence()])
        self.assertEqual(rows[0].attachment, TerminalAttachment.FOREGROUND)

    def test_new_terminal_or_multiplexer_does_not_require_a_recognizer(self):
        self.process(10, 1, 'new-host', '/opt/new-host')
        self.process(20, 10, 'tmux', '/usr/bin/tmux')
        self.process(30, 20, 'omp', '/usr/bin/omp', tty=1)
        row, = linux_agent_instances(os.getuid(), self.root)
        self.assertEqual(row.origin.label, 'Origin unknown')
        self.assertEqual(row.attachment, TerminalAttachment.FOREGROUND)

    def test_missing_inventory_root_fails_enumeration(self):
        with self.assertRaises(FileNotFoundError):
            linux_agent_instances(os.getuid(), self.root / 'missing')

    def test_built_in_and_additional_process_names_match_exactly(self):
        names = ('codex', 'claude', 'opencode', 'gemini', 'copilot')
        for pid, name in enumerate((*names, 'example-agent', 'another_agent', 'example-agent2', 'node'), 10):
            self.process(pid, 1, name, '/usr/bin/node')
        self.assertEqual(tuple(row.tool for row in linux_agent_instances(os.getuid(), self.root)), names)
        rows = linux_agent_instances(
            os.getuid(), self.root, extra_process_names=['example-agent', 'another_agent', 'example-agent'],
        )
        self.assertEqual(tuple(row.tool for row in rows), (*names, 'example-agent', 'another_agent'))

    def test_extra_process_names_are_validated_before_scanning(self):
        for names in ('codex', [''], ['node*'], ['/usr/bin/node'], ['éclair'], ['a' * 16], ['valid'] * 33):
            with self.subTest(names=names), self.assertRaises(ValueError):
                linux_agent_instances(os.getuid(), self.root / 'missing', extra_process_names=names)

    def test_live_scan_merges_persistent_and_one_off_process_names(self):
        config = self.root / 'termrecall' / 'agent-process-names.conf'
        config.parent.mkdir()
        config.write_text('# local agents — optional\n\nexample-agent\nomp\n', encoding='utf-8')
        config.chmod(0o600)
        with patch.dict(os.environ, XDG_CONFIG_HOME=str(self.root)), patch(
            'termrecall.agent_inventory.sys.platform', 'linux',
        ), patch('termrecall.agent_inventory.linux_agent_instances') as scan:
            live_agent_instances(extra_process_names=['second-agent', 'example-agent'])
        scan.assert_called_once_with(os.getuid(), extra_process_names=['example-agent', 'second-agent'])

    def test_invalid_persistent_names_never_start_a_scan(self):
        config = self.root / 'termrecall' / 'agent-process-names.conf'
        config.parent.mkdir()
        config.touch(mode=0o600)
        with patch.dict(os.environ, XDG_CONFIG_HOME=str(self.root)), patch(
            'termrecall.agent_inventory.sys.platform', 'linux',
        ), patch('termrecall.agent_inventory.linux_agent_instances') as scan:
            config.write_text('node*\n')
            with self.assertRaisesRegex(ValueError, 'exact ASCII process names'):
                live_agent_instances()
            config.write_text('example-agent\n')
            config.chmod(0o666)
            with self.assertRaisesRegex(ValueError, 'writable only by its owner'):
                live_agent_instances()
        scan.assert_not_called()

    def test_enumeration_error_after_first_entry_propagates(self):
        self.process(10, 1, 'pi', '/usr/bin/node')
        error = OSError(errno.EIO, 'directory read failed')

        def entries():
            yield SimpleNamespace(name='10')
            raise error

        with patch('termrecall.process_inventory.os.scandir') as scandir:
            scandir.return_value.__enter__.return_value = entries()
            with self.assertRaises(OSError) as raised:
                linux_agent_instances(os.getuid(), self.root)
        self.assertIs(raised.exception, error)

    def test_enumeration_limit_fails_instead_of_returning_partial_inventory(self):
        self.process(10, 1, 'pi', '/usr/bin/node')
        (self.root / 'self').mkdir()
        with patch('termrecall.process_inventory._MAX_PROC_ENTRIES', 1):
            with self.assertRaises(OSError) as raised:
                linux_agent_instances(os.getuid(), self.root)
        self.assertEqual(raised.exception.errno, errno.EOVERFLOW)

    def test_root_permission_failure_during_sampling_is_not_skipped(self):
        self.process(10, 1, 'pi', '/usr/bin/node')
        error = PermissionError(errno.EACCES, 'root no longer accessible')
        with patch('termrecall.processes.os.open', side_effect=[
            os.open(self.root, os.O_RDONLY | os.O_DIRECTORY), error,
        ]):
            with self.assertRaises(PermissionError) as raised:
                linux_agent_instances(os.getuid(), self.root)
        self.assertEqual(raised.exception.errno, errno.EACCES)

    def test_process_stat_read_failure_propagates(self):
        self.process(10, 1, 'pi', '/usr/bin/node')
        error = OSError(errno.EIO, 'stat read failed')
        with patch('termrecall.processes.os.read', side_effect=error):
            with self.assertRaises(OSError) as raised:
                linux_agent_instances(os.getuid(), self.root)
        self.assertEqual(raised.exception.errno, errno.EIO)

    def test_malformed_stat_raises_oserror(self):
        self.process(10, 1, 'pi', '/usr/bin/node')
        (self.root / '10' / 'stat').write_text('invalid stat')
        with self.assertRaisesRegex(OSError, 'process stat'):
            linux_agent_instances(os.getuid(), self.root)

    def test_exited_and_permission_denied_processes_are_skipped(self):
        (self.root / '10').mkdir()  # No stat: the process exited after enumeration.
        self.process(20, 1, 'pi', '/usr/bin/node')
        self.process(30, 1, 'omp', '/usr/bin/omp')
        real_open = os.open

        def open_process(path, *args, **kwargs):
            if path == '20':
                raise PermissionError(errno.EACCES, 'process directory denied')
            return real_open(path, *args, **kwargs)

        with patch('termrecall.processes.os.open', side_effect=open_process):
            rows = linux_agent_instances(os.getuid(), self.root)
        self.assertEqual([row.pid for row in rows], [30])

    def test_executable_read_failure_propagates(self):
        self.process(10, 1, 'kitty', '/usr/bin/kitty')
        self.process(20, 10, 'pi', '/usr/bin/node')
        error = OSError(errno.EIO, 'executable read failed')
        with patch('termrecall.process_inventory.os.readlink', side_effect=error):
            with self.assertRaises(OSError) as raised:
                linux_agent_instances(os.getuid(), self.root)
        self.assertIs(raised.exception, error)

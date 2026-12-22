# SPDX-License-Identifier: GPL-3.0-or-later
"""Cross-platform unit tests for public macOS backend dispatch and helpers."""

from io import StringIO
import importlib.util
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from termrecall.agent_inventory import (
    OriginEvidence,
    TerminalAttachment,
    darwin_agent_instances,
    live_agent_instances,
)
from termrecall.cli import run
from termrecall.darwin_inventory_transport import (
    DarwinInventoryTransportError,
    resolve_darwin_helper_path,
)
from termrecall.darwin_process_inventory import _DarwinProcessRow
from termrecall.paths import read_boot_id, resolve_paths
from termrecall.tty_inventory import (
    TTYForegroundMember,
    TTYSession,
    _encode_darwin_device,
    darwin_tty_sessions,
    tty_device_label,
)

_BOOT_ID = '11111111-2222-4333-8444-555555555555'


class DarwinPublicTests(unittest.TestCase):
    def test_resolve_darwin_helper_validates_bundled_executable(self):
        with TemporaryDirectory() as directory:
            pkg = Path(directory)
            libexec = pkg / 'libexec'
            libexec.mkdir()
            helper = libexec / 'termrecall-darwin-process'
            with self.assertRaises(DarwinInventoryTransportError):
                resolve_darwin_helper_path(pkg)
            helper.write_bytes(b'#!/bin/sh\n')
            helper.chmod(0o600)
            with self.assertRaisesRegex(DarwinInventoryTransportError, 'not executable'):
                resolve_darwin_helper_path(pkg)
            helper.chmod(0o757)
            with self.assertRaisesRegex(DarwinInventoryTransportError, 'world-writable'):
                resolve_darwin_helper_path(pkg)
            helper.chmod(0o755)
            self.assertEqual(resolve_darwin_helper_path(pkg), helper)

    def test_darwin_tty_sessions_maps_device_and_members(self):
        def row(pid, parent, pgid, sid, tty, fg, start_us, name):
            return _DarwinProcessRow(pid, parent, pgid, sid, tty, fg, start_us, name)

        first = (
            row(100, 1, 100, 100, (16, 7), 120, 1000, 'zsh'),
            row(120, 100, 120, 100, (16, 7), 120, 2000, 'claude'),
        )
        with patch('termrecall.darwin_tty_inventory._read_boot_id', return_value=_BOOT_ID), patch(
            'termrecall.darwin_tty_inventory._scan_processes', side_effect=[first, first],
        ):
            sessions = darwin_tty_sessions('/fake/helper')
        self.assertEqual(sessions, (
            TTYSession(
                100,
                _encode_darwin_device(16, 7),
                120,
                (TTYForegroundMember(120, 2000, 'claude'),),
            ),
        ))
        with patch('termrecall.tty_inventory.sys.platform', 'darwin'):
            self.assertEqual(tty_device_label(sessions[0].tty), '16:7')

    def test_darwin_agent_instances_tracks_ancestry_and_attachment(self):
        def row(pid, parent, pgid, sid, tty, fg, start_us, name):
            return _DarwinProcessRow(pid, parent, pgid, sid, tty, fg, start_us, name)

        snapshot = (
            row(10, 1, 10, 10, None, None, 100, 'iTerm2'),
            row(20, 10, 20, 20, (16, 3), 30, 200, 'zsh'),
            row(30, 20, 30, 20, (16, 3), 30, 300, 'codex'),
            row(40, 20, 40, 20, (16, 3), 30, 400, 'omp'),
            row(50, 10, 50, 50, None, None, 500, 'T3 Code'),
            row(60, 50, 60, 50, None, None, 600, 'pi'),
            row(70, 20, 70, 20, (16, 3), 30, 700, 'my-agent'),
        )
        with patch('termrecall.darwin_inventory_transport._read_boot_id', return_value=_BOOT_ID), patch(
            'termrecall.darwin_inventory_transport._scan_processes', side_effect=[snapshot, snapshot],
        ):
            rows = darwin_agent_instances('/fake/helper', extra_process_names=['my-agent'])
        self.assertEqual([(r.pid, r.tool, r.origin, r.attachment) for r in rows], [
            (30, 'codex', OriginEvidence(None, 'iTerm2', True), TerminalAttachment.FOREGROUND),
            (40, 'omp', OriginEvidence(None, 'iTerm2', True), TerminalAttachment.OTHER),
            (60, 'pi', OriginEvidence('T3 Code', 'iTerm2', True), TerminalAttachment.NONE),
            (70, 'my-agent', OriginEvidence(None, 'iTerm2', True), TerminalAttachment.OTHER),
        ])

    def test_darwin_agent_instances_clears_unstable_ancestry(self):
        def row(pid, parent, pgid, sid, tty, fg, start_us, name):
            return _DarwinProcessRow(pid, parent, pgid, sid, tty, fg, start_us, name)

        first = (
            row(10, 1, 10, 10, None, None, 100, 'iTerm2'),
            row(20, 10, 20, 20, (16, 3), 20, 200, 'claude'),
        )
        second = (
            row(10, 1, 10, 10, None, None, 999, 'iTerm2'),  # PID reused between scans.
            row(20, 10, 20, 20, (16, 3), 20, 200, 'claude'),
        )
        with patch('termrecall.darwin_inventory_transport._read_boot_id', return_value=_BOOT_ID), patch(
            'termrecall.darwin_inventory_transport._scan_processes', side_effect=[first, second],
        ):
            row_out, = darwin_agent_instances('/fake/helper')
        self.assertEqual(row_out.origin, OriginEvidence())
        self.assertEqual(row_out.attachment, TerminalAttachment.FOREGROUND)

    def test_darwin_boot_change_fails_inventory(self):
        with patch('termrecall.darwin_inventory_transport._read_boot_id', side_effect=[_BOOT_ID, 'other']), patch(
            'termrecall.darwin_inventory_transport._scan_processes', return_value=(),
        ):
            with self.assertRaisesRegex(OSError, 'boot identity changed'):
                darwin_agent_instances('/fake/helper')

    def test_live_agent_instances_dispatches_to_darwin(self):
        expected = ()
        with TemporaryDirectory() as cfg, patch.dict(os.environ, XDG_CONFIG_HOME=cfg), patch(
            'termrecall.agent_inventory.sys.platform', 'darwin',
        ), patch('termrecall.agent_inventory.darwin_agent_instances', return_value=expected) as scan:
            self.assertEqual(live_agent_instances(extra_process_names=['custom-agent']), expected)
        scan.assert_called_once_with(extra_process_names=['custom-agent'])

    def test_read_boot_id_dispatches_to_darwin_helper(self):
        with patch('termrecall.paths.sys.platform', 'darwin'), patch(
            'termrecall.darwin_inventory_transport.resolve_darwin_helper_path', return_value=Path('/fake/helper'),
        ), patch('termrecall.darwin_inventory_transport._read_boot_id', return_value=_BOOT_ID) as helper:
            self.assertEqual(read_boot_id(), _BOOT_ID)
        helper.assert_called_once_with(Path('/fake/helper'))

    def test_resolve_paths_on_darwin_without_xdg_runtime_dir(self):
        home = Path('/Users/example')
        with patch('termrecall.paths.sys.platform', 'darwin'):
            paths = resolve_paths({'TMPDIR': '/var/folders/aa/bb/T/'}, 501, home)
        self.assertEqual(paths.runtime_dir, Path('/var/folders/aa/bb/T/termrecall'))
        self.assertEqual(paths.state_dir, home / '.local/state/termrecall')
        self.assertEqual(paths.config_dir, home / '.config/termrecall')

    def test_launchd_plist_path_cli(self):
        stdout, stderr = StringIO(), StringIO()
        self.assertEqual(run(['launchd-plist-path'], StringIO(), stdout, stderr), 0)
        plist_path = Path(stdout.getvalue().strip())
        self.assertTrue(plist_path.is_file(), plist_path)
        self.assertIn('io.github.ayushparkara.termrecall.agents', plist_path.read_text(encoding='utf-8'))
        self.assertEqual(stderr.getvalue(), '')

    def test_launchd_plist_renders_xml_escaped_executable(self):
        stdout, stderr = StringIO(), StringIO()
        exe = '/Applications/R&D <test>/termrecall'
        self.assertEqual(run(['launchd-plist', '--executable', exe], StringIO(), stdout, stderr), 0)
        rendered = stdout.getvalue()
        self.assertIn('<string>/Applications/R&amp;D &lt;test&gt;/termrecall</string>', rendered)
        self.assertNotIn('__TERMRECALL_BIN__', rendered)
        self.assertEqual(stderr.getvalue(), '')

    def test_launchd_plist_rejects_relative_executable(self):
        stdout, stderr = StringIO(), StringIO()
        self.assertNotEqual(run(['launchd-plist', '--executable', 'relative/termrecall'], StringIO(), stdout, stderr), 0)
        self.assertEqual(stdout.getvalue(), '')
        self.assertIn('absolute path', stderr.getvalue())

    def test_setup_wheel_tag_never_labels_single_arch_darwin_as_universal2(self):
        try:
            import setuptools.command.bdist_wheel  # noqa: F401
        except ImportError:
            self.skipTest('setuptools.command.bdist_wheel not installed')
        spec = importlib.util.spec_from_file_location('termrecall_setup', Path(__file__).resolve().parents[1] / 'setup.py')
        module = importlib.util.module_from_spec(spec)
        with patch('setuptools.setup'):
            spec.loader.exec_module(module)
        for arch, expected in (
            ('arm64', 'macosx_11_0_arm64'),
            ('x86_64', 'macosx_10_13_x86_64'),
        ):
            with self.subTest(arch=arch), patch.object(
                module._bdist_wheel, 'get_tag', return_value=('cp312', 'cp312', 'macosx_10_13_universal2'),
            ), patch.object(module.sys, 'platform', 'darwin'), patch.object(
                module.sys_platform, 'machine', return_value=arch,
            ):
                instance = module.bdist_wheel.__new__(module.bdist_wheel)
                self.assertEqual(instance.get_tag(), ('py3', 'none', expected))

    def test_darwin_device_snapshot_round_trip(self):
        # Verify Darwin-encoded dev_t (major=16, minor=7) passes agent_snapshot validation.
        from termrecall.agent_snapshot import _validate_tty_rows

        encoded = _encode_darwin_device(16, 7)
        _validate_tty_rows((TTYSession(100, encoded, 120, (TTYForegroundMember(120, 2000, 'claude'),)),))
        self.assertNotEqual(encoded, 0)
        self.assertEqual(json.loads(json.dumps(encoded)), encoded)


if __name__ == '__main__':
    unittest.main()

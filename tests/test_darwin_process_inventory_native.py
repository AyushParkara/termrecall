# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in acceptance checks for a developer-built Darwin inventory helper.

On macOS only, supply the dedicated test binary explicitly (never PATH lookup)::

    TERMRECALL_DARWIN_TEST_HELPER=/absolute/path/to/test-helper \
        PYTHONPATH=src python3 -m unittest discover -s tests \
        -p test_darwin_process_inventory_native.py -v

The private helper contract is ``HELPER boot-id`` / ``HELPER scan``. This module
uses only the pure wire decoder, not the application transport. It builds,
installs, downloads, and restores nothing; a passing run is not a macOS support
claim. The PTY fixture runs a short isolated Python process, never a shell.
"""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import time
import unittest

from termrecall.darwin_process_inventory import _decode_boot_id, _decode_scan


_HELPER_ENV = 'TERMRECALL_DARWIN_TEST_HELPER'
_TIMEOUT = 10.0
_SCAN_CAP = 16 * 1024 * 1024
_STDERR_CAP = 64 * 1024

# A fresh interpreter avoids forking Python runtime state on macOS. Report via a
# separate pipe; do not write to/read from the terminal or change its contents.
_PTY_CHILD = r'''
import fcntl
import json
import os
import signal
import subprocess
import sys
import termios

slave = int(sys.argv[1])
os.setsid()
fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
signal.signal(signal.SIGTTOU, signal.SIG_IGN)
os.tcsetpgrp(slave, os.getpgrp())
device = os.fstat(slave).st_rdev
report = {
    "pid": os.getpid(), "parent": os.getppid(),
    "pgid": os.getpgrp(), "sid": os.getsid(0),
    "tty": [os.major(device), os.minor(device)],
}

def report_foreground():
    report["foreground_pgid"] = os.tcgetpgrp(slave)
    print(json.dumps(report), flush=True)

# This child owns a second process group in the same session. Its private
# pipe closes even if the session leader has to be killed during cleanup.
with subprocess.Popen(
    [sys.executable, "-I", "-S", "-c", "import os; os.read(0, 1)"],
    stdin=subprocess.PIPE, process_group=0,
) as member:
    report["member_pgid"] = os.getpgid(member.pid)
    report_foreground()
    for command in sys.stdin.buffer:
        target = {b"member\n": report["member_pgid"], b"leader\n": report["pgid"]}[command]
        os.tcsetpgrp(slave, target)
        report_foreground()
'''


def _reap(process):
    """Bounded cleanup even when the test/helper fails or the fixture hangs."""
    if process.stdin is not None:
        process.stdin.close()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)
    finally:
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()


def _capture(argv, stdout_cap):
    """Require successful exit plus EOF, with bounded time and both pipe sizes."""
    process = subprocess.Popen(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, shell=False, close_fds=True,
    )
    buffers = {'stdout': bytearray(), 'stderr': bytearray()}
    deadline = time.monotonic() + _TIMEOUT
    try:
        with selectors.DefaultSelector() as selector:
            for stream, name in ((process.stdout, 'stdout'), (process.stderr, 'stderr')):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AssertionError(f'{argv!r}: output/EOF deadline exceeded')
                for key, _ in selector.select(remaining):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    output = buffers[key.data]
                    output.extend(chunk)
                    limit = stdout_cap if key.data == 'stdout' else _STDERR_CAP
                    if len(output) > limit:
                        raise AssertionError(f'{argv!r}: {key.data} exceeded {limit} bytes')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError(f'{argv!r}: exit deadline exceeded')
        try:
            code = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as error:
            raise AssertionError(f'{argv!r}: exit deadline exceeded') from error
        if code != 0:
            detail = bytes(buffers['stderr'][:2048]).decode('utf-8', errors='replace')
            raise AssertionError(f'{argv!r}: exit {code}; stderr={detail!r}')
        return bytes(buffers['stdout'])
    finally:
        # On failure, kill before waiting: an uncooperative helper must not
        # consume an additional full deadline or leave a direct child behind.
        if process.poll() is None:
            process.kill()
        _reap(process)


def _ready_line(process):
    """Read one small fixture readiness line without an unbounded readline."""
    deadline = time.monotonic() + _TIMEOUT
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        os.set_blocking(process.stdout.fileno(), False)
        selector.register(process.stdout, selectors.EVENT_READ)
        while b'\n' not in output:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise AssertionError('private PTY fixture readiness deadline exceeded')
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk:
                raise AssertionError(f'private PTY fixture exited before readiness: {process.poll()}')
            output.extend(chunk)
            if len(output) > 4096:
                raise AssertionError('private PTY fixture readiness exceeded 4096 bytes')
    return json.loads(output)


@contextmanager
def _private_pty():
    # Imports/creation are inside the opt-in path, so Linux collection opens no
    # PTYs and does not require Darwin-only termios constants.
    import pty

    master, slave = pty.openpty()
    process = None
    try:
        before_us = time.time_ns() // 1000
        process = subprocess.Popen(
            [sys.executable, '-I', '-S', '-c', _PTY_CHILD, str(slave)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            pass_fds=(slave,), shell=False, close_fds=True,
        )
        os.close(slave)
        slave = None
        report = _ready_line(process)
        after_us = time.time_ns() // 1000
        yield process, report, before_us, after_us
    finally:
        try:
            if process is not None:
                _reap(process)
        finally:
            if slave is not None:
                os.close(slave)
            os.close(master)


@unittest.skipUnless(sys.platform == 'darwin', 'native Darwin acceptance requires macOS; unrun here')
class DarwinProcessInventoryNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        supplied = os.environ.get(_HELPER_ENV)
        if not supplied:
            raise unittest.SkipTest(f'opt-in only: supply a dedicated test binary in {_HELPER_ENV}')
        helper = Path(supplied)
        if not helper.is_absolute():
            raise AssertionError(f'{_HELPER_ENV} must be an absolute path, not a PATH command')
        if not helper.is_file() or not os.access(helper, os.X_OK):
            raise AssertionError(f'{_HELPER_ENV} must name an existing executable test binary')
        cls.helper = str(helper)

    def _scan(self):
        return _decode_scan(_capture([self.helper, 'scan'], _SCAN_CAP))

    def _row_for(self, rows, pid):
        matching = [row for row in rows if row.pid == pid]
        self.assertEqual(len(matching), 1, f'expected one eligible current-user row for live PID {pid}')
        return matching[0]

    def test_native_boot_id_is_stable_and_matches_kernel(self):
        first = _decode_boot_id(_capture([self.helper, 'boot-id'], 128))
        second = _decode_boot_id(_capture([self.helper, 'boot-id'], 128))
        self.assertEqual(first, second, 'boot identity changed between fresh helper invocations')
        # Independent kernel oracle prevents a constant/fabricated UUID from
        # passing solely because two helper calls agree with one another.
        kernel = _capture(['/usr/sbin/sysctl', '-n', 'kern.bootsessionuuid'], 128)
        self.assertEqual(first, kernel.decode('ascii').strip().lower())

    def test_native_scan_preserves_test_process_identity(self):
        pid = os.getpid()
        expected = (pid, os.getppid(), os.getpgrp(), os.getsid(0))
        observed_us = time.time_ns() // 1000
        first = self._row_for(self._scan(), pid)
        second = self._row_for(self._scan(), pid)
        for row in (first, second):
            self.assertEqual((row.pid, row.parent, row.pgid, row.sid), expected)
            self.assertLessEqual(row.start_us, observed_us)
            self.assertTrue(row.name)
        self.assertEqual(first.start_us, second.start_us, 'live PID start identity must be stable')

    def test_native_scan_matches_controlled_private_pty(self):
        with _private_pty() as (process, report, before_us, after_us):
            self.assertIsNone(process.poll(), 'PTY fixture must still be alive during the scan')
            self.assertEqual(report['pid'], process.pid)
            self.assertEqual(report['parent'], os.getpid())
            self.assertEqual(report['sid'], process.pid, 'fixture must own its new session')
            self.assertEqual(report['pgid'], process.pid)
            self.assertEqual(report['foreground_pgid'], process.pid)
            first = self._row_for(self._scan(), process.pid)
            second = self._row_for(self._scan(), process.pid)
            self.assertIsNone(process.poll(), 'PTY fixture exited during inventory')
            for row in (first, second):
                self.assertEqual((row.parent, row.sid, row.pgid),
                                 (report['parent'], report['sid'], report['pgid']))
                self.assertEqual(row.tty, tuple(report['tty']))
                self.assertEqual(row.foreground_pgid, report['foreground_pgid'])
                # Integer microseconds must locate the child start within its
                # actual creation window, not a Linux-style tick counter.
                self.assertGreaterEqual(row.start_us, before_us)
                self.assertLessEqual(row.start_us, after_us)
            self.assertEqual(first.start_us, second.start_us)

    def test_native_scan_follows_private_pty_foreground_changes(self):
        with _private_pty() as (process, report, _, _):
            member_pgid = report['member_pgid']
            self.assertNotEqual(member_pgid, process.pid)
            first = self._row_for(self._scan(), process.pid)
            self.assertEqual(first.foreground_pgid, process.pid)

            for command, expected in ((b'member\n', member_pgid), (b'leader\n', process.pid)):
                with self.subTest(expected_foreground=expected):
                    process.stdin.write(command)
                    process.stdin.flush()
                    self.assertEqual(_ready_line(process)['foreground_pgid'], expected)
                    row = self._row_for(self._scan(), process.pid)
                    self.assertEqual(row.foreground_pgid, expected)
                    self.assertEqual((row.sid, row.pgid, row.tty, row.start_us),
                                     (first.sid, first.pgid, first.tty, first.start_us))


if __name__ == '__main__':
    unittest.main()

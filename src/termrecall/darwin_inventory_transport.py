# SPDX-License-Identifier: GPL-3.0-or-later
"""Private, opt-in transport for an explicitly supplied inventory test helper.

Nothing discovers or dispatches to this helper automatically. Collection uses a
single wall-clock deadline, including process exit after pipe EOF. On failure the
private process group is killed and the direct child is given at most one extra
second to reap; no collected prefix is returned. Process creation itself is an
OS call and cannot be interrupted by this synchronous transport.
"""

import math
import os
from pathlib import Path
import selectors
import signal
import subprocess
import time

from termrecall.darwin_process_inventory import (
    _MAX_BOOT_ID_BYTES,
    _MAX_SCAN_BYTES,
    _DarwinProcessRow,
    _decode_boot_id,
    _decode_scan,
)

_DEFAULT_TIMEOUT = 2.0
_MAX_STDERR_BYTES = 64 * 1024
_READ_CHUNK_BYTES = 64 * 1024
_REAP_TIMEOUT = 1.0


class _DarwinInventoryTransportError(RuntimeError):
    """The whole collection failed; no partial inventory is available."""


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _DarwinInventoryTransportError('inventory helper deadline exceeded')
    return remaining


def _run_helper(
    helper_path: str | Path, mode: str, *, timeout: float = _DEFAULT_TIMEOUT,
) -> bytes:
    """Collect a successful complete response, bounded while reading both pipes.

    Only absolute paths and the literal modes ``scan`` / ``boot-id`` are
    accepted. The helper receives exactly that single argument, no shell and
    EOF on stdin. Stdout is capped at the decoder's mode-specific limit; stderr
    is counted but discarded, with an independent 64 KiB cap. Limits include
    every byte, including whitespace and LF. Errors never include helper output.
    """
    path = os.fspath(helper_path)
    if not isinstance(path, str) or not os.path.isabs(path) or '\0' in path:
        raise ValueError('inventory helper requires an absolute text path')
    if mode not in ('scan', 'boot-id'):
        raise ValueError('inventory helper mode must be scan or boot-id')
    if (isinstance(timeout, bool) or not isinstance(timeout, (float, int))
            or not math.isfinite(timeout) or timeout <= 0):
        raise ValueError('inventory helper timeout must be finite and positive')

    deadline = time.monotonic() + timeout
    stdout_limit = _MAX_SCAN_BYTES if mode == 'scan' else _MAX_BOOT_ID_BYTES
    stdout = bytearray()
    stderr_bytes = 0
    process = None
    try:
        process = subprocess.Popen(
            [path, mode], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, shell=False, close_fds=True,
            start_new_session=True,
        )
        with selectors.DefaultSelector() as selector:
            for stream, label in ((process.stdout, 'stdout'), (process.stderr, 'stderr')):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, label)
            while selector.get_map():
                events = selector.select(_remaining(deadline))
                for key, _events in events:
                    _remaining(deadline)
                    is_stdout = key.data == 'stdout'
                    used = len(stdout) if is_stdout else stderr_bytes
                    limit = stdout_limit if is_stdout else _MAX_STDERR_BYTES
                    try:
                        # One extra byte detects overflow without collecting an
                        # unbounded chunk or depending on a final size check.
                        chunk = os.read(key.fd, min(_READ_CHUNK_BYTES, limit - used + 1))
                    except (BlockingIOError, InterruptedError):
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    if used + len(chunk) > limit:
                        raise _DarwinInventoryTransportError(
                            f'inventory helper {key.data} byte limit exceeded',
                        )
                    if is_stdout:
                        stdout.extend(chunk)
                    else:
                        stderr_bytes += len(chunk)
            try:
                returncode = process.wait(timeout=_remaining(deadline))
            except subprocess.TimeoutExpired as error:
                raise _DarwinInventoryTransportError('inventory helper deadline exceeded') from error
            _remaining(deadline)
            if returncode != 0:
                raise _DarwinInventoryTransportError('inventory helper exited unsuccessfully')
            return bytes(stdout)
    except OSError as error:
        raise _DarwinInventoryTransportError('inventory helper process or pipe operation failed') from error
    finally:
        if process is not None:
            try:
                if process.returncode is None:
                    # Do not poll here: the unreaped leader reserves the group
                    # ID, even if only descendants are keeping pipes open.
                    # Once wait() has reaped the leader, do not signal that ID.
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    finally:
                        try:
                            process.wait(timeout=_REAP_TIMEOUT)
                        except subprocess.TimeoutExpired:
                            # No unbounded wait on an uninterruptible OS process.
                            pass
            finally:
                for stream in (process.stdout, process.stderr):
                    if stream is not None:
                        stream.close()


def _scan_processes(
    helper_path: str | Path, *, timeout: float = _DEFAULT_TIMEOUT,
) -> tuple[_DarwinProcessRow, ...]:
    """Decode a complete scan only after successful bounded collection."""
    return _decode_scan(_run_helper(helper_path, 'scan', timeout=timeout))


def _read_boot_id(helper_path: str | Path, *, timeout: float = _DEFAULT_TIMEOUT) -> str:
    """Decode the exact boot UUID; never provide a fallback identity."""
    return _decode_boot_id(_run_helper(helper_path, 'boot-id', timeout=timeout))

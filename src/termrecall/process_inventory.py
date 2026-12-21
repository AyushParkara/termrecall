# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded, read-only process inventory on Linux."""

from dataclasses import dataclass
import errno
import os
from pathlib import Path

from termrecall.processes import (
    ProcessFilesystemError, ProcessInspectionError, ProcessStat, _DIRECTORY_FLAGS, _read_process_entry,
)

_MAX_PROC_ENTRIES = 65_536
_MAX_DISPLAY_NAME_CHARS = 64


def display_process_name(name: str) -> str:
    """Keep the kernel process label printable and bounded for display."""
    printable = ''.join(char if char.isprintable() else '?' for char in name[:_MAX_DISPLAY_NAME_CHARS])
    return printable.strip() or '?'


def _process_unavailable(error: OSError) -> bool:
    return isinstance(error, (FileNotFoundError, ProcessLookupError, PermissionError)) or (
        error.errno in {errno.ENOENT, errno.ESRCH, errno.EACCES, errno.EPERM}
    )


@dataclass(frozen=True, slots=True)
class ProcessSample:
    stat: ProcessStat
    name: str


@dataclass(frozen=True, slots=True)
class LinuxProcessProvider:
    uid: int
    proc: Path

    def pids(self) -> tuple[int, ...]:
        pids = []
        root_fd = os.open(self.proc, _DIRECTORY_FLAGS)
        try:
            with os.scandir(root_fd) as entries:
                for count, entry in enumerate(entries, start=1):
                    if count > _MAX_PROC_ENTRIES:
                        raise OSError(errno.EOVERFLOW, 'process inventory entry limit exceeded', self.proc)
                    if entry.name.isascii() and entry.name.isdecimal():
                        pid = int(entry.name)
                        if pid > 0:
                            pids.append(pid)
        finally:
            os.close(root_fd)
        return tuple(pids)

    def sample(self, pid: int) -> ProcessSample | None:
        try:
            info, name, state = _read_process_entry(pid, self.proc, uid=self.uid)
        except ProcessInspectionError as error:
            cause = error.__cause__
            if isinstance(cause, OSError):
                if not isinstance(error, ProcessFilesystemError) and _process_unavailable(cause):
                    return None
                raise OSError(cause.errno, str(error), self.proc) from error
            raise OSError(str(error)) from error
        except OSError as error:
            if _process_unavailable(error):
                return None
            raise
        return None if state in {'Z', 'X', 'x'} else ProcessSample(info, name)

    def executable(self, pid: int) -> Path | None:
        # Open the root separately so a root failure cannot look like a vanished PID.
        root_fd = os.open(self.proc, _DIRECTORY_FLAGS)
        try:
            try:
                return Path(os.readlink(f'{pid}/exe', dir_fd=root_fd))
            except OSError as error:
                if _process_unavailable(error):
                    return None
                raise
        finally:
            os.close(root_fd)

# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only controlling-TTY observations on Linux and macOS.

On Linux, ``tty`` is the raw signed 32-bit ``tty_nr`` from ``/proc`` and
``start_time`` is kernel start ticks. On macOS, ``tty`` encodes the Darwin
``(major, minor)`` pair via ``(major << 24) | minor`` (matching Darwin's
``os.makedev``) and ``start_time`` is Unix-epoch microseconds.
Observations are not shell or terminal-ownership claims.
"""

from collections import defaultdict
from dataclasses import dataclass
import os
from pathlib import Path
import sys

from termrecall.process_inventory import LinuxProcessProvider, ProcessSample, display_process_name


def _encode_darwin_device(major: int, minor: int) -> int:
    raw = (major << 24) | minor
    if raw >= 1 << 31:
        raw -= 1 << 32
    return raw


def tty_device_label(tty: int) -> str:
    """Format an encoded controlling-TTY device number as ``major:minor``."""
    device = tty & 0xFFFFFFFF
    if sys.platform == 'darwin':
        return f'{(device >> 24) & 0xFF}:{device & 0xFFFFFF}'
    return f'{os.major(device)}:{os.minor(device)}'


@dataclass(frozen=True, slots=True)
class TTYForegroundMember:
    pid: int
    start_time: int
    name: str


@dataclass(frozen=True, slots=True)
class TTYSession:
    """A session ID and raw Linux tty_nr, with any confirmed foreground members.

    A missing foreground PGID means unknown, not that the TTY is idle.
    Membership describes a process group, not a distinct job or a shell.
    The host is unknown: this inventory does not infer terminal ownership.
    """

    session_id: int
    tty: int
    foreground_pgid: int | None
    foreground_members: tuple[TTYForegroundMember, ...]
    host: str | None = None


def _session_key(entry: ProcessSample) -> tuple[int, int]:
    return entry.stat.session, entry.stat.tty


def linux_tty_sessions(uid: int, proc: Path = Path('/proc')) -> tuple[TTYSession, ...]:
    """Scan same-UID processes in two passes, without requiring a session leader.

    Rows are ordered by (session ID, tty_nr), and members by PID. The result
    is not an atomic snapshot and only includes visible, revalidated members.
    Inventory errors from the process provider propagate to the caller.
    """
    provider = LinuxProcessProvider(uid, proc)
    initial: dict[int, ProcessSample] = {}
    reports: dict[tuple[int, int], set[int]] = defaultdict(set)
    for pid in sorted(set(provider.pids())):
        entry = provider.sample(pid)
        if entry is None:
            continue
        key = _session_key(entry)
        if key[0] > 0 and key[1] != 0:
            initial[pid] = entry
            reports[key].add(entry.stat.foreground)

    visible: dict[tuple[int, int], list[TTYForegroundMember]] = defaultdict(list)
    for pid, entry in initial.items():
        refreshed = provider.sample(pid)
        if refreshed is None:
            continue
        key = _session_key(refreshed)
        current = refreshed.stat
        if key in reports:
            # A conflicting TPGID in either pass counts even if the reporting
            # process itself cannot be revalidated as a member of the session.
            reports[key].add(current.foreground)
        if key != _session_key(entry) or current.start != entry.stat.start:
            continue
        members = visible[key]
        if entry.stat.group == current.group == current.foreground > 0:
            members.append(TTYForegroundMember(pid, current.start, display_process_name(refreshed.name)))

    rows = []
    for key, members in sorted(visible.items()):
        groups = reports[key]
        if len(groups) == 1 and members:
            rows.append(TTYSession(*key, next(iter(groups)), tuple(members)))
        else:
            rows.append(TTYSession(*key, None, ()))
    return tuple(rows)


def darwin_tty_sessions(
    helper_path: str | Path | None = None, *, timeout: float | None = None,
) -> tuple[TTYSession, ...]:
    """Scan the current user's controlling TTYs on macOS using the Darwin helper."""
    from termrecall.darwin_inventory_transport import _DEFAULT_TIMEOUT, resolve_darwin_helper_path
    from termrecall.darwin_tty_inventory import _collect_darwin_tty_inventory

    path = resolve_darwin_helper_path() if helper_path is None else helper_path
    effective_timeout = _DEFAULT_TIMEOUT if timeout is None else timeout
    try:
        inventory = _collect_darwin_tty_inventory(path, timeout=effective_timeout)
    except RuntimeError as error:
        raise OSError(str(error)) from error
    return tuple(
        TTYSession(
            session.session_id,
            _encode_darwin_device(*session.device),
            session.foreground_pgid,
            tuple(
                TTYForegroundMember(member.pid, member.start_us, member.name)
                for member in session.foreground_members
            ),
        )
        for session in inventory.sessions
    )


def live_tty_sessions() -> tuple[TTYSession, ...]:
    """Scan the current user's controlling TTYs on Linux or macOS."""
    if sys.platform == 'linux':
        return linux_tty_sessions(os.getuid())
    if sys.platform == 'darwin':
        return darwin_tty_sessions()
    raise NotImplementedError('TTY session inventory requires Linux or macOS')

# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only Linux controlling-TTY observations, not shell or ownership claims."""

from collections import defaultdict
from dataclasses import dataclass
import os
from pathlib import Path
import sys

from termrecall.process_inventory import LinuxProcessProvider, ProcessSample, display_process_name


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


def live_tty_sessions() -> tuple[TTYSession, ...]:
    """Scan the current user's controlling TTYs on Linux."""
    if sys.platform != 'linux':
        raise NotImplementedError('TTY session inventory currently requires Linux')
    return linux_tty_sessions(os.getuid())

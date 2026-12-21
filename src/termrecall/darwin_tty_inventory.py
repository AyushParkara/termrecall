# SPDX-License-Identifier: GPL-3.0-or-later
"""Private read-only projection of Darwin controlling-terminal observations."""

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from termrecall.darwin_inventory_transport import (
    _DEFAULT_TIMEOUT,
    _DarwinInventoryTransportError,
    _read_boot_id,
    _scan_processes,
)
from termrecall.darwin_process_inventory import _DarwinProcessRow


@dataclass(frozen=True, slots=True)
class _DarwinTTYForegroundMember:
    pid: int
    start_us: int  # Unix epoch microseconds.
    name: str


@dataclass(frozen=True, slots=True)
class _DarwinTTYSession:
    session_id: int
    device: tuple[int, int]  # Darwin major/minor pair.
    foreground_pgid: int | None  # Unknown when missing or inconsistent.
    foreground_members: tuple[_DarwinTTYForegroundMember, ...]


@dataclass(frozen=True, slots=True)
class _DarwinTTYInventory:
    boot_id: str
    sessions: tuple[_DarwinTTYSession, ...]


def _by_session(
    rows: tuple[_DarwinProcessRow, ...],
) -> dict[tuple[int, tuple[int, int]], list[_DarwinProcessRow]]:
    sessions = defaultdict(list)
    for row in rows:
        if row.tty is not None:
            sessions[row.sid, row.tty].append(row)
    return sessions


def _foreground(
    previous: list[_DarwinProcessRow], current: list[_DarwinProcessRow],
) -> tuple[int | None, tuple[_DarwinTTYForegroundMember, ...]]:
    # Scan rows are PID-ordered. Require the same visible identities and
    # process groups in both samples to avoid claiming membership across gaps.
    previous_identity = [(row.pid, row.start_us, row.pgid) for row in previous]
    current_identity = [(row.pid, row.start_us, row.pgid) for row in current]
    if previous_identity != current_identity:
        return None, ()

    reports = {row.foreground_pgid for row in previous}
    reports.update(row.foreground_pgid for row in current)
    if len(reports) != 1 or None in reports:
        return None, ()
    foreground_pgid = reports.pop()
    members = tuple(
        _DarwinTTYForegroundMember(row.pid, row.start_us, row.name)
        for row in current if row.pgid == foreground_pgid
    )
    return (foreground_pgid, members) if members else (None, ())


def _collect_darwin_tty_inventory(
    helper_path: str | Path, *, timeout: float = _DEFAULT_TIMEOUT,
) -> _DarwinTTYInventory:
    """Bracket two bounded scans with the kernel boot UUID.

    The timeout applies to each helper invocation. Only sessions visible in
    the second scan are returned. Member evidence covers visible same-UID
    rows and describes the two samples, with no claim about intervening state.
    Transport and validation failures propagate without partial observations.
    """
    boot_id = _read_boot_id(helper_path, timeout=timeout)
    previous = _by_session(_scan_processes(helper_path, timeout=timeout))
    current = _by_session(_scan_processes(helper_path, timeout=timeout))
    if _read_boot_id(helper_path, timeout=timeout) != boot_id:
        raise _DarwinInventoryTransportError('boot identity changed during Darwin TTY inventory')

    sessions = []
    for (sid, device), rows in sorted(current.items()):
        group, members = _foreground(previous.get((sid, device), []), rows)
        sessions.append(_DarwinTTYSession(sid, device, group, members))
    return _DarwinTTYInventory(boot_id, tuple(sessions))

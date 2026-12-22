# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded, local, display-only agent and TTY observations. Not recovery state."""

from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import errno
import fcntl
import json
import os
from pathlib import Path
import stat
from uuid import UUID

from termrecall.agent_inventory import (
    AgentInstance, OriginEvidence, TerminalAttachment, live_agent_instances, valid_agent_process_name,
)
from termrecall.lifecycle_fs import (
    _open_dir_chain, _validate_parent_fd, atomic_write, ensure_parent_directory,
)
from termrecall.paths import read_boot_id
from termrecall.state_compat import strip_unknown_fields, unknown_field_paths
from termrecall.tty_inventory import TTYForegroundMember, TTYSession, live_tty_sessions

_MAX_BYTES = 262_144
_MAX_ROWS = 1024
_MAX_TTY_MEMBERS = 1024  # Across all rows, not per session.
_MAX_NAME_CHARS = 64


@dataclass(frozen=True, slots=True)
class AgentSnapshot:
    boot_id: str
    observed_at: datetime
    rows: tuple[AgentInstance, ...]
    tty_rows: tuple[TTYSession, ...] | None = None  # None means not recorded, not an empty scan.


class InvalidObservation(ValueError):
    """Malformed payload in a verified private regular file."""


class UnsupportedObservationVersion(ValueError):
    """A snapshot version this build must not overwrite."""


class FrozenObservation(ValueError):
    """A saved observation this build must neither rewrite nor delete.

    Raised when a saved observation carries a version or a field this build
    does not understand.  The file is left byte-for-byte untouched so no
    information is dropped by an older build.
    """


def observation_path() -> Path:
    root = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state')
    return root / 'termrecall' / 'agents-last.json'


def automatic_path(*, previous: bool = False) -> Path:
    return observation_path().with_name('agents-previous-boot.json' if previous else 'agents-current-boot.json')


def _observe(*, include_ttys: bool = False, extra_process_names: Iterable[str] = ()) -> AgentSnapshot:
    boot = read_boot_id()
    rows = live_agent_instances(extra_process_names=extra_process_names)
    if len(rows) > _MAX_ROWS:
        raise ValueError('observation exceeded its agent row limit; previous observation unchanged')
    # The inventory entry points do not accept a shared PID list. Keep their
    # independent revalidation rather than caching process samples between scans.
    tty_rows = live_tty_sessions() if include_ttys else None
    if include_ttys and tty_rows is None:
        raise ValueError('TTY observation unavailable; previous observation unchanged')
    if read_boot_id() != boot:
        raise ValueError('boot changed during observation; previous observation unchanged')
    return AgentSnapshot(boot, datetime.now(timezone.utc), rows, tty_rows)


def _linux_pid(value: object) -> bool:
    return type(value) is int and 0 < value < 2**31


def _validate_tty_rows(rows: tuple[TTYSession, ...]) -> None:
    if len(rows) > _MAX_ROWS:
        raise ValueError('observation exceeded its TTY row limit')
    sessions = set()
    member_pids = set()
    for row in rows:
        sid, tty, pgid, members = row.session_id, row.tty, row.foreground_pgid, row.foreground_members
        if (not _linux_pid(sid) or type(tty) is not int or not -(2**31) <= tty < 2**31 or tty == 0
                or row.host is not None or (sid, tty) in sessions):
            raise ValueError('invalid TTY session observation')
        sessions.add((sid, tty))
        if (pgid is None and members) or (pgid is not None and (not _linux_pid(pgid) or not members)):
            raise ValueError('inconsistent TTY foreground observation')
        if len(member_pids) + len(members) > _MAX_TTY_MEMBERS:
            raise ValueError('observation exceeded its TTY foreground member limit')
        for member in members:
            if (not _linux_pid(member.pid) or member.pid in member_pids
                    or type(member.start_time) is not int or not 0 <= member.start_time < 2**64
                    or not isinstance(member.name, str) or not 0 < len(member.name) <= _MAX_NAME_CHARS
                    or not member.name.isprintable() or not member.name.strip()):
                raise ValueError('invalid TTY foreground member observation')
            member_pids.add(member.pid)


def _encode(snapshot: AgentSnapshot) -> bytes:
    payload = {'version': 1, 'boot_id': snapshot.boot_id, 'observed_at': snapshot.observed_at.isoformat(),
               'rows': [asdict(row) for row in snapshot.rows]}
    if snapshot.tty_rows is not None:
        _validate_tty_rows(snapshot.tty_rows)
        payload.update(version=2, tty_rows=[{
            'session_id': row.session_id, 'tty': row.tty, 'foreground_pgid': row.foreground_pgid,
            'foreground_members': [
                {'pid': member.pid, 'start_time': member.start_time, 'name': member.name}
                for member in row.foreground_members
            ],
        } for row in snapshot.tty_rows])
    data = json.dumps(payload, ensure_ascii=True).encode('ascii')
    if len(data) > _MAX_BYTES:
        raise ValueError('observation too large; previous observation unchanged')
    return data


def _decode_tty_rows(data: object) -> tuple[TTYSession, ...]:
    if not isinstance(data, list) or len(data) > _MAX_ROWS:
        raise ValueError
    rows = []
    member_count = 0
    for row in data:
        if not isinstance(row, dict) or set(row) != {'session_id', 'tty', 'foreground_pgid', 'foreground_members'}:
            raise ValueError
        members = row['foreground_members']
        if not isinstance(members, list):
            raise ValueError
        member_count += len(members)
        if member_count > _MAX_TTY_MEMBERS:
            raise ValueError
        rows.append(TTYSession(row['session_id'], row['tty'], row['foreground_pgid'],
                               tuple(TTYForegroundMember(**member) for member in members)))
    result = tuple(rows)
    _validate_tty_rows(result)
    return result


def _read_observation_bytes(path: Path) -> bytes | None:
    """Return the raw bytes of a verified private observation file, or None."""
    uid = os.getuid()
    try:
        directory, _ = _open_dir_chain(path.parent)
    except FileNotFoundError:
        return None
    try:
        _validate_parent_fd(directory, uid)
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(
                    f'refusing to follow {path.name}: it is a symbolic link'
                ) from exc
            raise ValueError(f'cannot read {path.name}: {exc}') from exc
    finally:
        os.close(directory)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError('observation file is not a private regular file')
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        # The version was not read; do not treat an oversized file as replaceable.
        raise ValueError('observation file exceeds its size limit')
    return raw


def _frozen_reason(path: Path) -> str | None:
    """Return why this build must not overwrite ``path``, or None."""
    raw = _read_observation_bytes(path)
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None  # corrupt data is replaceable once a new scan succeeds
    if not isinstance(data, dict) or type(data.get('version')) is not int:
        return None
    if data['version'] not in (1, 2):
        return f'unsupported saved observation version: {data["version"]}'
    unknown = unknown_field_paths(data, 'agent observation')
    if unknown:
        return f'field(s) this build does not understand ({", ".join(unknown)})'
    return None


def save_observation(path: Path, *, extra_process_names: Iterable[str] = ()) -> AgentSnapshot:
    reason = _frozen_reason(path)
    if reason is not None:
        raise FrozenObservation(
            f'refusing to overwrite {path.name}: {reason}. Upgrade TermRecall or move '
            f'the file aside; the file was left untouched.'
        )
    result = _observe(extra_process_names=extra_process_names)
    data = _encode(result)
    uid = os.getuid()
    ensure_parent_directory(path, uid, durable=True)
    atomic_write(path, data, 0o600, uid)
    return result


def collect_observation() -> AgentSnapshot:
    """One timer tick, serialized with other ticks. Preserve the old boot first."""
    current, previous = automatic_path(), automatic_path(previous=True)
    uid = os.getuid()
    ensure_parent_directory(current, uid, durable=True)
    directory, _ = _open_dir_chain(current.parent)
    try:
        _validate_parent_fd(directory, uid)
        fcntl.flock(directory, fcntl.LOCK_EX)
        result = _observe(include_ttys=True)
        data = _encode(result)
        try:
            old = _load_observation(current)
        except InvalidObservation:
            # Replace corrupt data only after obtaining a successful new scan.
            old = None
        if old is not None and old[2]:
            raise FrozenObservation(
                f'refusing to overwrite {current.name}: it contains field(s) this build '
                f'does not understand ({", ".join(old[2])}). Upgrade TermRecall or move the '
                f'file aside; the file was left untouched.'
            )
        if old is not None and old[0].boot_id != result.boot_id:
            try:
                _load_observation(previous)
            except InvalidObservation:
                pass  # The current slot is a validated replacement.
            reason = _frozen_reason(previous)
            if reason is not None:
                raise FrozenObservation(
                    f'refusing to overwrite {previous.name}: {reason}. Upgrade TermRecall '
                    f'or move the file aside; the file was left untouched.'
                )
            atomic_write(previous, old[1], 0o600, uid)
        atomic_write(current, data, 0o600, uid)
        return result
    finally:
        os.close(directory)


def previous_boot_observation() -> AgentSnapshot | None:
    boot = read_boot_id()
    # Before the timer's first run, the current slot still holds the last boot.
    invalid = None
    try:
        current = load_observation(automatic_path())
    except InvalidObservation as exc:
        invalid = exc
    else:
        if current is not None and current.boot_id != boot:
            return current
    previous = load_observation(automatic_path(previous=True))
    if previous is not None and previous.boot_id != boot:
        return previous
    if invalid is not None:
        raise invalid
    return None


def load_observation(path: Path) -> AgentSnapshot | None:
    decoded = _load_observation(path)
    return decoded[0] if decoded is not None else None


def _load_observation(path: Path) -> tuple[AgentSnapshot, bytes, tuple[str, ...]] | None:
    """Return ``(snapshot, original bytes, unknown top-level field paths)``."""
    raw = _read_observation_bytes(path)
    if raw is None:
        return None
    try:
        data = json.loads(raw)
        if not isinstance(data, dict) or type(data.get('version')) is not int:
            raise ValueError
        if data['version'] not in (1, 2):
            raise UnsupportedObservationVersion(f"unsupported saved observation version: {data['version']}")
        fields = {'version', 'boot_id', 'observed_at', 'rows'}
        if data['version'] == 2:
            fields.add('tty_rows')
        # Unknown-but-harmless top-level fields must not make a readable
        # observation look corrupt; they are stripped for decoding only and
        # reported so the caller refuses to rewrite the file.
        data, unknown = strip_unknown_fields(data, 'agent observation')
        if set(data) != fields:
            raise ValueError
        timestamp = datetime.fromisoformat(data['observed_at'])
        if timestamp.utcoffset() is None or not isinstance(data['rows'], list) or len(data['rows']) > _MAX_ROWS:
            raise ValueError
        rows = []
        for row in data['rows']:
            evidence = OriginEvidence(**row['origin'])
            if (type(row['pid']) is not int or row['pid'] <= 0
                    or type(row['start_time']) is not int or row['start_time'] < 0
                    or not valid_agent_process_name(row['tool']) or type(evidence.complete) is not bool
                    or any(label is not None and (not isinstance(label, str) or not label.isprintable() or len(label) > 64)
                           for label in (evidence.host, evidence.terminal))):
                raise ValueError
            rows.append(AgentInstance(row['pid'], row['start_time'], row['tool'], evidence,
                                      TerminalAttachment(row['attachment'])))
        tty_rows = _decode_tty_rows(data['tty_rows']) if data['version'] == 2 else None
        return AgentSnapshot(str(UUID(data['boot_id'])), timestamp, tuple(rows), tty_rows), raw, unknown
    except UnsupportedObservationVersion:
        raise
    except (AttributeError, ValueError, TypeError, KeyError, RecursionError, OverflowError) as exc:
        raise InvalidObservation('invalid saved agent observation') from exc

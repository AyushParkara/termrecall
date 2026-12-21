# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode private Darwin inventory responses without invoking a helper.

The caller must supply complete stdout only after clean EOF and successful exit
within its deadline, enforcing the same byte limits while reading stdout.
"""

from dataclasses import dataclass
import json
import re

_MAX_SCAN_BYTES = 16 * 1024 * 1024
_MAX_BOOT_ID_BYTES = 128
_MAX_ROWS = 65_536
_MAX_PID = 99_999  # Private v1 wire limit, not a Darwin guarantee.
_NODEV = (255, 16_777_215)
_MAX_START_US = (1 << 63) - 1
_ROW_KEYS = frozenset({'pid', 'parent', 'pgid', 'sid', 'tty', 'foreground_pgid', 'start_us', 'name_hex'})
_NAME_HEX = re.compile(r'(?:[0-9a-f]{2}){0,31}')
_BOOT_ID = re.compile(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}')


class _DarwinInventoryDecodeError(ValueError):
    """Invalid private helper response; no partial result is available."""


@dataclass(frozen=True, slots=True)
class _DarwinProcessRow:
    pid: int
    parent: int
    pgid: int
    sid: int
    tty: tuple[int, int] | None  # Darwin (major, minor), not Linux tty_nr.
    foreground_pgid: int | None  # A terminal report, not confirmed membership.
    start_us: int  # Unix-epoch microseconds, not Linux start ticks.
    name: str  # Display only.


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise _DarwinInventoryDecodeError('duplicate JSON key')
        obj[key] = value
    return obj


def _parse_int(token: str) -> int:
    # No valid v1 integer has more than 19 digits. Bound conversion itself.
    if len(token.removeprefix('-')) > 19:
        raise _DarwinInventoryDecodeError('JSON integer out of range')
    return int(token)


def _reject_noninteger_number(_token: str) -> None:
    raise _DarwinInventoryDecodeError('only JSON integers are allowed')


def _require_keys(value: object, keys: set[str] | frozenset[str], where: str) -> dict[str, object]:
    if not isinstance(value, dict) or value.keys() != keys:
        raise _DarwinInventoryDecodeError(f'unexpected {where} keys or type')
    return value


def _integer(value: object, minimum: int, maximum: int, field: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise _DarwinInventoryDecodeError(f'invalid {field}')
    return value


def _decode_response(stdout: bytes, limit: int, field: str) -> object:
    if not isinstance(stdout, bytes):
        raise _DarwinInventoryDecodeError('expected response bytes')
    if len(stdout) > limit:
        raise _DarwinInventoryDecodeError('response byte limit exceeded')
    # The final LF follows the object directly; json.loads verifies its contents.
    if not stdout.endswith(b'}\n') or stdout.find(b'\n') != len(stdout) - 1 or b'\r' in stdout:
        raise _DarwinInventoryDecodeError('expected one LF-terminated JSON object')
    try:
        response = json.loads(
            stdout.decode('utf-8'), object_pairs_hook=_unique_object,
            parse_int=_parse_int, parse_float=_reject_noninteger_number,
            parse_constant=_reject_noninteger_number,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise _DarwinInventoryDecodeError('invalid UTF-8 JSON response') from error
    envelope = _require_keys(response, {'version', field}, 'response')
    _integer(envelope['version'], 1, 1, 'version')
    return envelope[field]


def _decode_row(value: object) -> _DarwinProcessRow:
    row = _require_keys(value, _ROW_KEYS, 'row')
    tty = row['tty']
    device = None
    if tty is not None:
        if not isinstance(tty, list) or len(tty) != 2:
            raise _DarwinInventoryDecodeError('invalid tty pair')
        device = (
            _integer(tty[0], 0, _NODEV[0], 'tty major'),
            _integer(tty[1], 0, _NODEV[1], 'tty minor'),
        )
        if device == _NODEV:
            raise _DarwinInventoryDecodeError('tty must not encode NODEV')
    foreground_pgid = row['foreground_pgid']
    if foreground_pgid is not None:
        if device is None:
            raise _DarwinInventoryDecodeError('foreground_pgid requires a tty')
        foreground_pgid = _integer(foreground_pgid, 1, _MAX_PID, 'foreground_pgid')

    name_hex = row['name_hex']
    if not isinstance(name_hex, str) or not _NAME_HEX.fullmatch(name_hex):
        raise _DarwinInventoryDecodeError('invalid name_hex')
    native_name = bytes.fromhex(name_hex)
    if b'\0' in native_name:
        raise _DarwinInventoryDecodeError('name_hex contains NUL')
    name = native_name.decode('utf-8', errors='replace')
    label = ''.join(c if c.isprintable() else '?' for c in name).strip() or '?'

    return _DarwinProcessRow(
        pid=_integer(row['pid'], 1, _MAX_PID, 'pid'),
        parent=_integer(row['parent'], 0, _MAX_PID, 'parent'),
        pgid=_integer(row['pgid'], 1, _MAX_PID, 'pgid'),
        sid=_integer(row['sid'], 1, _MAX_PID, 'sid'),
        tty=device,
        foreground_pgid=foreground_pgid,
        start_us=_integer(row['start_us'], 1, _MAX_START_US, 'start_us'),
        name=label,
    )


def _decode_scan(stdout: bytes) -> tuple[_DarwinProcessRow, ...]:
    """Return all validated rows; empty means no visible eligible rows this pass."""
    rows = _decode_response(stdout, _MAX_SCAN_BYTES, 'rows')
    if not isinstance(rows, list) or len(rows) > _MAX_ROWS:
        raise _DarwinInventoryDecodeError('invalid rows type or row limit exceeded')

    decoded = []
    previous_pid = 0
    for value in rows:
        row = _decode_row(value)
        if row.pid <= previous_pid:
            raise _DarwinInventoryDecodeError('PIDs must be strictly increasing')
        decoded.append(row)
        previous_pid = row.pid
    return tuple(decoded)


def _decode_boot_id(stdout: bytes) -> str:
    """Return the canonical boot UUID string; never substitute another identity."""
    boot_id = _decode_response(stdout, _MAX_BOOT_ID_BYTES, 'boot_id')
    if not isinstance(boot_id, str) or not _BOOT_ID.fullmatch(boot_id):
        raise _DarwinInventoryDecodeError('invalid boot_id')
    return boot_id

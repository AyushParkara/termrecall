# SPDX-License-Identifier: GPL-3.0-or-later
"""Read and revalidate local GitHub Copilot CLI session state."""

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from itertools import islice
import json
import os
from pathlib import Path
import re
import stat
from typing import BinaryIO

from termrecall.lifecycle_fs import UnsafeLifecyclePath, _open_dir_chain
from termrecall.sessions import (
    SessionRecord, _iter_head_lines, _scan_tail, clean_preview, normalize_activity,
)

_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_MAX_ENTRIES = 2000
_MAX_HEADER = 64 * 1024
_MAX_WORKSPACE = 32 * 1024
_READ_ERRORS = (OSError, UnsafeLifecyclePath, ValueError, RecursionError)


def copilot_store(home: Path, env: Mapping[str, str]) -> Path:
    override = env.get("COPILOT_HOME")
    return Path(override) if override else home / ".copilot"


def _absolute(value: object) -> bool:
    if not isinstance(value, str) or not value.isprintable():
        return False
    path = Path(value)
    return path.anchor == "/" and ".." not in path.parts and str(path) == value


def _check_owned(fd: int, kind) -> None:
    info = os.fstat(fd)
    if not kind(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ValueError("unsafe Copilot session state")


@contextmanager
def _directory(name: str, *, parent: int | None = None) -> Iterator[int]:
    if parent is None:
        if not _absolute(name):
            raise ValueError("invalid Copilot store")
        fd, _ = _open_dir_chain(Path(name))
    else:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        _check_owned(fd, stat.S_ISDIR)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _regular_file(parent: int, name: str) -> Iterator[BinaryIO]:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        _check_owned(fd, stat.S_ISREG)
        yield stream


def _workspace(session: int) -> dict[str, str]:
    # Copilot writes a flat YAML mapping. Recognize only the scalar forms needed
    # for identity and display, without interpreting tags, aliases or nesting.
    with _regular_file(session, "workspace.yaml") as stream:
        raw = stream.read(_MAX_WORKSPACE + 1)
    if len(raw) > _MAX_WORKSPACE:
        raise ValueError("oversized Copilot workspace")
    fields = {}
    for line in raw.decode("utf-8").splitlines():
        key, separator, value = line.partition(":")
        if not separator or key not in {"id", "cwd", "name", "created_at", "updated_at"}:
            continue
        if key in fields:
            raise ValueError("duplicate Copilot workspace field")
        value = value.strip()
        if value.startswith('"'):
            try:
                value = json.loads(value)
            except ValueError:
                value = ""
        elif value.startswith("'") and value.endswith("'"):
            value = value[1:-1].replace("''", "'")
        else:
            value = value.split(" #", 1)[0].rstrip()
        fields[key] = value if isinstance(value, str) else ""
    return fields


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("duplicate Copilot event field")
        fields[key] = value
    return fields


def _event(raw: bytes) -> dict:
    try:
        row = json.loads(raw)
    except (ValueError, RecursionError):
        return {}
    return row if isinstance(row, dict) else {}


def _read_session(root: int, store: str, session_id: str, *, cwd: str | None = None) -> SessionRecord:
    with _directory(session_id, parent=root) as session:
        workspace = _workspace(session)
        recorded_cwd = workspace.get("cwd")
        if (workspace.get("id") != session_id or not _absolute(recorded_cwd)
                or (cwd is not None and cwd != recorded_cwd)):
            raise ValueError("Copilot workspace identity mismatch")
        with _regular_file(session, "events.jsonl") as events:
            first_line = events.readline(_MAX_HEADER + 1)
            if len(first_line) > _MAX_HEADER:
                raise ValueError("oversized Copilot session header")
            first = json.loads(first_line, object_pairs_hook=_unique_fields)
            if not isinstance(first, dict):
                raise ValueError("invalid Copilot session header")
            data = first.get("data")
            context = data.get("context") if isinstance(data, dict) else None
            # Some versions omit context. When a cwd is present it must agree
            # with the independently verified workspace metadata.
            if (first.get("type") != "session.start" or not isinstance(data, dict)
                    or data.get("sessionId") != session_id
                    or (isinstance(context, dict) and "cwd" in context
                        and context["cwd"] != recorded_cwd)):
                raise ValueError("Copilot event identity mismatch")
            path = Path(store) / "session-state" / session_id / "events.jsonl"
            if cwd is not None:
                return SessionRecord("copilot", session_id, recorded_cwd, source_path=str(path), store=store)

            summary = ""
            count = 1
            for line in _iter_head_lines(events):
                count += 1
                row = _event(line)
                data = row.get("data")
                if row.get("type") == "user.message" and isinstance(data, dict):
                    content = data.get("content")
                    if isinstance(content, str) and (summary := clean_preview(content)):
                        break
            last, _ = _scan_tail(path, stream=events)
    started = normalize_activity(first.get("timestamp")) or normalize_activity(workspace.get("created_at"))
    last = max(last, normalize_activity(workspace.get("updated_at")), started)
    return SessionRecord(
        "copilot", session_id, recorded_cwd, title=clean_preview(workspace.get("name", "")),
        summary=summary, first_activity=started, last_activity=last, record_count=count,
        source_path=str(path), store=store, activity_verified=bool(last),
    )


def iter_copilot_history(home: Path, env: Mapping[str, str]) -> Iterator[SessionRecord]:
    """Yield sessions with matching native metadata and event stream identity."""
    store = str(copilot_store(home, env))
    try:
        with _directory(store) as config, _directory("session-state", parent=config) as root:
            with os.scandir(root) as entries:
                for entry in islice(entries, _MAX_ENTRIES):
                    if not _UUID.fullmatch(entry.name):
                        continue
                    try:
                        yield _read_session(root, store, entry.name)
                    except _READ_ERRORS:
                        continue
    except _READ_ERRORS:
        return


def validate_copilot_session(session_id: str, cwd: str, store: str) -> bool:
    """Check the exact session again immediately before offering native resume."""
    if not isinstance(session_id, str) or not _UUID.fullmatch(session_id) or not _absolute(cwd):
        return False
    try:
        with _directory(store) as config, _directory("session-state", parent=config) as root:
            _read_session(root, store, session_id, cwd=cwd)
        return Path(cwd).is_dir()
    except _READ_ERRORS:
        return False

# SPDX-License-Identifier: GPL-3.0-or-later
"""Persist explicit T3 browser references independently of captured sessions."""

from dataclasses import dataclass
import errno
import fcntl
import json
import os
from pathlib import Path
import stat

from termrecall.lifecycle_fs import (
    _open_dir_chain, _validate_parent_fd, atomic_write, ensure_parent_directory,
)
from termrecall.state_compat import strip_unknown_fields
from termrecall.t3_reference import T3ThreadReference, parse_t3_thread_link

_MAX_BOOKMARKS = 128
_MAX_BYTES = 262_144


@dataclass(frozen=True, slots=True)
class T3Bookmark:
    reference: T3ThreadReference
    title: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.reference, T3ThreadReference):
            raise ValueError("expected an exact T3 thread reference")
        if not isinstance(self.title, str) or len(self.title) > 120 or (self.title and not self.title.isprintable()):
            raise ValueError("T3 bookmark title must contain at most 120 printable characters")


def bookmark_path() -> Path:
    root = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    return root / "termrecall" / "t3-bookmarks.json"


class FrozenBookmarks(ValueError):
    """Saved bookmarks this build must neither rewrite nor delete."""


def _load(directory: int, name: str) -> tuple[tuple[T3Bookmark, ...], tuple[str, ...]]:
    """Return ``(bookmarks, unknown field paths)`` for a verified private file."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        return (), ()
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"refusing to follow {name}: it is a symbolic link") from exc
        raise ValueError(f"cannot read {name}: {exc}") from exc
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600):
            raise ValueError("T3 bookmarks must be a private owned regular file")
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise ValueError("T3 bookmarks exceed their size limit")
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict) or type(payload.get("version")) is not int:
            raise ValueError
        if payload["version"] != 1:
            raise ValueError(f"unsupported saved T3 bookmarks version: {payload['version']}")
        # Unknown-but-harmless fields must not make saved bookmarks unreadable;
        # they are stripped for decoding only and reported so the caller
        # refuses to rewrite the file and drop them.
        payload, unknown = strip_unknown_fields(payload, "bookmarks")
        if set(payload) != {"version", "bookmarks"}:
            raise ValueError
        rows = payload["bookmarks"]
        if not isinstance(rows, list) or len(rows) > _MAX_BOOKMARKS:
            raise ValueError
        result = []
        seen = set()
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"url", "title"} or not isinstance(row["url"], str):
                raise ValueError
            bookmark = T3Bookmark(parse_t3_thread_link(row["url"]), row["title"])
            if bookmark.reference in seen:
                raise ValueError
            seen.add(bookmark.reference)
            result.append(bookmark)
        return tuple(result), unknown
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid or unsupported T3 bookmarks file") from exc


def list_t3_bookmarks(path: Path) -> tuple[T3Bookmark, ...]:
    try:
        directory, _ = _open_dir_chain(path.parent)
    except FileNotFoundError:
        return ()
    try:
        _validate_parent_fd(directory, os.getuid())
        return _load(directory, path.name)[0]
    finally:
        os.close(directory)


def remember_t3_bookmark(path: Path, bookmark: T3Bookmark) -> None:
    _update_bookmarks(path, bookmark.reference, bookmark)


def forget_t3_bookmark(path: Path, reference: T3ThreadReference) -> bool:
    return _update_bookmarks(path, reference, None)


def _update_bookmarks(path: Path, reference: T3ThreadReference, bookmark: T3Bookmark | None) -> bool:
    uid = os.getuid()
    if bookmark is not None:
        ensure_parent_directory(path, uid, durable=True)
    try:
        directory, _ = _open_dir_chain(path.parent)
    except FileNotFoundError:
        if bookmark is None:
            return False
        raise
    try:
        _validate_parent_fd(directory, uid)
        fcntl.flock(directory, fcntl.LOCK_EX)
        current, unknown = _load(directory, path.name)
        if unknown:
            raise FrozenBookmarks(
                f"refusing to rewrite {path.name}: it contains field(s) this build does not "
                f"understand ({', '.join(unknown)}). Upgrade TermRecall or move the file "
                f"aside; the file was left untouched."
            )
        updated = tuple(item for item in current if item.reference != reference)
        if bookmark is not None:
            if len(updated) >= _MAX_BOOKMARKS:
                raise ValueError("T3 bookmark limit reached")
            updated = (bookmark, *updated)
        if updated == current:
            return False
        rows = [{"url": item.reference.url, "title": item.title} for item in updated]
        data = json.dumps({"version": 1, "bookmarks": rows}, ensure_ascii=False).encode("utf-8")
        if len(data) > _MAX_BYTES:
            raise ValueError("T3 bookmarks exceed their size limit")
        atomic_write(path, data, 0o600, uid)
        return True
    finally:
        os.close(directory)

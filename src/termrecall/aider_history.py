# SPDX-License-Identifier: GPL-3.0-or-later
"""Identify Aider's project chat file without inspecting its contents."""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Iterable, Mapping
from pathlib import Path

from termrecall.installer_probe import has_private_write_access
from termrecall.sessions import SessionRecord, normalize_activity

_CHAT_FILENAME = ".aider.chat.history.md"
_MAX_PROJECTS = 256


def _identity(path: Path) -> tuple[str, float]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or not has_private_write_access(fd, info) or info.st_size == 0):
            raise ValueError("Aider chat must be nonempty and privately writable")
    finally:
        os.close(fd)
    revision = (str(path), info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    fingerprint = hashlib.sha256(repr(revision).encode("utf-8", errors="surrogatepass")).hexdigest()
    return f"chat-{fingerprint}", info.st_mtime


def read_aider_histories(projects: Iterable[Path], env: Mapping[str, str]) -> list[SessionRecord]:
    configured = env.get("TERMRECALL_AIDER_PROJECTS", "")
    roots = [Path(path) for path in configured.split(os.pathsep, _MAX_PROJECTS) if path]
    candidates = dict.fromkeys(path for path in (*roots, *projects) if path.is_absolute())
    records = {}
    for project in list(candidates)[:_MAX_PROJECTS]:
        try:
            cwd = project.resolve(strict=True)
            if not str(cwd).isprintable():
                continue
            path = cwd / _CHAT_FILENAME
            session_id, mtime = _identity(path)
        except (OSError, ValueError, RuntimeError):
            continue
        last_activity = normalize_activity(mtime)
        records[path] = SessionRecord(
            "aider", session_id, str(cwd), title="Aider project chat history",
            last_activity=last_activity, source_path=str(path), activity_verified=bool(last_activity),
        )
    return list(records.values())


def resolve_aider_history(session_id: str, cwd: Path, path: Path) -> tuple[str, ...]:
    if not cwd.is_absolute() or path != cwd / _CHAT_FILENAME:
        return ()
    try:
        if cwd.resolve(strict=True) != cwd or _identity(path)[0] != session_id:
            return ()
    except (OSError, ValueError, RuntimeError):
        return ()
    return ("aider", "--chat-history-file", str(path), "--restore-chat-history")

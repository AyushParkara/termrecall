# SPDX-License-Identifier: GPL-3.0-or-later
"""Read explicit local provider definitions and their data-only session exports."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tomllib
from collections.abc import Mapping
from pathlib import Path

from termrecall.sessions import SessionRecord, clean_preview, normalize_activity

_PROVIDER_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
_SESSION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,127}")
_MAX_CONFIG = 32_768
_MAX_CATALOG = 2 * 1024 * 1024


def _read_owned(path: Path, maximum: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("expected a regular file writable only by its owner, the current user")
        data = stream.read(maximum + 1)
        if len(data) > maximum:
            raise ValueError("file exceeds size limit")
        return data


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("catalog contains duplicate JSON field names")
        result[key] = value
    return result


def _text(value: object, maximum: int) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum or not value.isprintable():
        raise ValueError("invalid or overly long text value")
    return value


def _path(value: object) -> Path:
    path = Path(_text(value, 768))
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("expected an absolute path")
    return path


def _catalog_rows(tool: str, catalog: Path, argv: tuple[str, ...]) -> list[SessionRecord]:
    data = json.loads(_read_owned(catalog, _MAX_CATALOG), object_pairs_hook=_unique_fields)
    if (not isinstance(data, dict) or set(data) != {"version", "sessions"}
            or type(data["version"]) is not int or data["version"] != 1):
        raise ValueError("expected a version 1 session catalog")
    rows = data["sessions"]
    if not isinstance(rows, list) or len(rows) > 1000:
        raise ValueError("expected at most 1000 sessions")
    records = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or not {"id", "cwd"} <= row.keys() <= {
            "id", "cwd", "store", "title", "last_activity",
        }:
            raise ValueError("session rows support id, cwd, store, title, and last_activity")
        session_id = _text(row["id"], 128)
        store = _text(row.get("store", "default"), 32)
        if not _SESSION_ID.fullmatch(session_id) or not _PROVIDER_ID.fullmatch(store):
            raise ValueError("invalid session or store identifier")
        identity = store, session_id
        if identity in seen:
            raise ValueError("duplicate session ID in the same store")
        seen.add(identity)
        cwd = str(_path(row["cwd"]))
        title = row.get("title", "")
        if not isinstance(title, str) or len(title) > 256:
            raise ValueError("invalid session title")
        last_activity = normalize_activity(row.get("last_activity"))
        launch = tuple({"{session_id}": session_id, "{store}": store}.get(arg, arg) for arg in argv)
        records.append(SessionRecord(
            tool, session_id, cwd, title=clean_preview(title), last_activity=last_activity,
            source_path=str(catalog), store=store, activity_verified=bool(last_activity),
            provider_argv=launch,
        ))
    return records


def configured_sessions(
    home: Path, env: Mapping[str, str], reserved: set[str], *, tool: str | None = None,
) -> tuple[list[SessionRecord], dict[str, str]]:
    """Load opted-in providers, isolating a bad provider from the rest."""
    config_root = Path(env.get("XDG_CONFIG_HOME") or home / ".config")
    if not config_root.is_absolute():
        config_root = home / ".config"
    try:
        config = tomllib.loads(_read_owned(config_root / "termrecall/providers.toml", _MAX_CONFIG).decode("utf-8"))
    except FileNotFoundError:
        return [], {}
    except (OSError, ValueError, RecursionError):
        return [], {"providers.toml": "unreadable or invalid configuration"}

    providers = config.get("provider")
    if set(config) != {"provider"} or not isinstance(providers, list) or len(providers) > 16:
        return [], {"providers.toml": "expected at most 16 provider tables"}
    records: list[SessionRecord] = []
    status: dict[str, str] = {}
    seen: set[str] = set()
    for index, row in enumerate(providers, 1):
        key = f"provider {index}"
        try:
            if not isinstance(row, dict) or set(row) not in ({"id", "catalog"}, {"id", "catalog", "executable", "args"}):
                raise ValueError("expected id and catalog, optionally with both executable and args")
            name = _text(row["id"], 32)
            if not _PROVIDER_ID.fullmatch(name) or name in reserved or name in seen:
                raise ValueError("provider ID is invalid, built-in, or duplicated")
            seen.add(name)
            key = name
            if tool is not None and tool != name:
                continue
            argv: tuple[str, ...] = ()
            if "executable" in row:
                args = row["args"]
                if not isinstance(args, list) or not 1 <= len(args) <= 16:
                    raise ValueError("args must have 1 to 16 literal arguments")
                argv = (str(_path(row["executable"])), *(_text(arg, 512) for arg in args))
                if argv.count("{session_id}") != 1:
                    raise ValueError("args must contain {session_id} once as its own argument")
            found = _catalog_rows(name, _path(row["catalog"]), argv)
            if argv and "{store}" not in argv and any(record.store != "default" for record in found):
                raise ValueError("named stores require a {store} resume argument")
        except (ValueError, RecursionError) as exc:
            # JSON/TOML decoder errors may include catalog text.
            status[key] = "invalid session catalog" if isinstance(exc, (json.JSONDecodeError, UnicodeError, RecursionError)) else str(exc)
        except OSError:
            status[key] = "session catalog is unavailable"
        else:
            records.extend(found)
            availability = "directory only"
            if argv:
                availability = "executable available" if shutil.which(argv[0]) else "executable unavailable"
            status[key] = f"{len(found)} imported session(s), {availability}"
    return records, status

# SPDX-License-Identifier: GPL-3.0-or-later
"""Read Gemini CLI recordings and revalidate exact project-scoped resume."""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Mapping

from termrecall.sessions import SessionRecord, clean_preview, normalize_activity

_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
_SLUG = re.compile(r"[a-z0-9-]+")
_MAX_SCAN_BYTES = 64 * 1024 * 1024
_MAX_SESSION_BYTES = 32 * 1024 * 1024
_MAX_REGISTRY_BYTES = 1024 * 1024
_MAX_FILES = 5000
_UNAVAILABLE = "Gemini CLI cannot be verified to resume this exact recording."


def _runtime(home: Path, env: Mapping[str, str] | None) -> Path:
    values = os.environ if env is None else env
    profile = Path(values.get("GEMINI_CLI_HOME") or home)
    if not profile.is_absolute():
        raise ValueError("Gemini CLI home must be absolute for project-scoped resume")
    if values.get("SANDBOX") == "sandbox-exec":
        profile /= ".cache"
    return (profile / ".gemini").resolve()


class _ScanBudgetExceeded(Exception):
    pass


@dataclass
class _ScanBudget:
    remaining: int


def _read(path: Path, limit: int, budget: _ScanBudget) -> str:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb", buffering=0) as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise ValueError("Gemini store entry is not an owned regular file")
        if info.st_size > limit:
            raise ValueError("Gemini recording exceeds the read budget")
        if info.st_size >= budget.remaining:
            raise _ScanBudgetExceeded
        data = handle.read(info.st_size + 1)
        budget.remaining -= len(data)
        if len(data) != info.st_size:
            raise ValueError("Gemini store entry changed during the scan")
    return data.decode("utf-8")


def _absolute_path(value: object) -> str:
    if isinstance(value, str) and os.path.isabs(value) and "\0" not in value:
        return os.path.normpath(value)
    return ""


def _registry(root: Path, budget: _ScanBudget) -> dict[str, str]:
    try:
        projects = json.loads(_read(root / "projects.json", _MAX_REGISTRY_BYTES, budget))["projects"]
    except FileNotFoundError:
        return {}
    if not isinstance(projects, dict):
        raise ValueError("Invalid Gemini project registry")
    if any(not _absolute_path(path) or not isinstance(slug, str) or not _SLUG.fullmatch(slug)
           for path, slug in projects.items()):
        raise ValueError("Invalid Gemini project registry entry")
    return {_absolute_path(path): slug for path, slug in projects.items()}


def _marker(directory: Path, budget: _ScanBudget) -> str:
    try:
        cwd = _absolute_path(_read(directory / ".project_root", 16 * 1024, budget).strip())
    except FileNotFoundError:
        return ""
    if not cwd:
        raise ValueError("Invalid Gemini project owner")
    return cwd


def _marker_projects(root: Path, cwd: str, budget: _ScanBudget) -> set[str]:
    projects: set[str] = set()
    for base in (root / "tmp", root / "history"):
        if base.resolve() != base:
            raise ValueError("Gemini project directory is redirected")
        if not base.exists():
            continue
        for index, directory in enumerate(base.iterdir()):
            if index >= _MAX_FILES:
                raise ValueError("Gemini project directory exceeds the scan budget")
            if not directory.is_dir() or directory.resolve() != directory:
                continue
            if _marker(directory, budget) == cwd:
                projects.add(directory.name)
    return projects


def _hash(cwd: str) -> str:
    return hashlib.sha256(cwd.encode("utf-8")).hexdigest()


def _owners(root: Path, project: Path, registry: dict[str, str], budget: _ScanBudget) -> set[str]:
    slug = project.name
    owners = {cwd for cwd, registered in registry.items() if registered == slug}
    owners.update(cwd for cwd in registry if _hash(cwd) == slug)
    for directory in (project, root / "history" / slug):
        if directory.resolve() != directory:
            raise ValueError("Gemini project directory is redirected")
        owner = _marker(directory, budget)
        if owner:
            owners.add(owner)
    return owners


def _prompt(message: dict) -> str:
    content = message.get("content")
    if isinstance(content, dict):
        content = content.get("text")
    if isinstance(content, list):
        content = " ".join(
            part["text"] for part in content
            if isinstance(part, dict) and isinstance(part.get("text"), str)
        )
    if not isinstance(content, str):
        return ""
    preview = clean_preview(content)
    if message.get("type") == "user" and preview.startswith(
        ("/", "?", "<session_context>", "<hook_context>")
    ):
        return ""
    return preview


def _recording(path: Path, cwd: str, root: Path, budget: _ScanBudget) -> SessionRecord | None:
    data = _read(path, _MAX_SESSION_BYTES, budget)
    if path.suffix == ".json":
        metadata = json.loads(data)
        if not isinstance(metadata, dict) or not isinstance(metadata.get("messages"), list):
            return None
        events = iter(())
    else:
        lines = iter(data.splitlines())
        metadata = json.loads(next(lines, "null"))
        if not isinstance(metadata, dict):
            return None
        events = (json.loads(line) for line in lines if line.strip())
    session_id = metadata.get("sessionId")
    project_hash = metadata.get("projectHash")
    if not isinstance(session_id, str) or not _UUID.fullmatch(session_id):
        return None
    if project_hash != _hash(cwd):
        raise ValueError("Gemini recording does not belong to its project")
    if metadata.get("kind") == "subagent":
        return None

    messages: dict[str, dict] = {}
    chunks = metadata.get("messages", [])
    _replace_messages(messages, chunks)
    for event in events:
        if not isinstance(event, dict):
            continue
        if isinstance(event.get("$set"), dict):
            update = event["$set"]
            if "messages" in update:
                _replace_messages(messages, update["messages"])
            metadata.update(update)
        elif "$rewindTo" in event:
            ids = list(messages)
            target = event["$rewindTo"]
            if target in ids:
                for key in ids[ids.index(target):]:
                    messages.pop(key)
        elif isinstance(event.get("$patch"), dict):
            _patch_messages(messages, event["$patch"])
        elif isinstance(event.get("id"), str) and "type" in event:
            messages[event["id"]] = event
        elif "sessionId" in event and "projectHash" in event:
            metadata.update(event)
    if metadata.get("sessionId") != session_id or metadata.get("projectHash") != project_hash:
        raise ValueError("Gemini recording changes its identity")
    if metadata.get("kind") == "subagent":
        return None
    preview = next(
        (text for message in messages.values()
         if message.get("type") == "user" and (text := _prompt(message))),
        "",
    )
    if not preview and not any(
        message.get("type") == "gemini"
        and (_prompt(message) or message.get("toolCalls") or message.get("thoughts"))
        for message in messages.values()
    ):
        return None
    first = normalize_activity(metadata.get("startTime"))
    last = normalize_activity(metadata.get("lastUpdated")) or first
    title = metadata.get("summary")
    return SessionRecord(
        tool="gemini", session_id=session_id, cwd=cwd, store=str(root),
        title=clean_preview(title) if isinstance(title, str) else "", summary=preview,
        first_activity=first, last_activity=last, activity_verified=bool(last),
        record_count=len(messages), source_path=str(path),
    )


def _replace_messages(messages: dict[str, dict], records: object) -> None:
    if isinstance(records, list):
        messages.clear()
        messages.update(
            (item.get("id", str(index)), item)
            for index, item in enumerate(records)
            if isinstance(item, dict) and isinstance(item.get("id", ""), str)
        )


def _patch_messages(messages: dict[str, dict], patch: dict) -> None:
    updates = patch.get("updates", [])
    for update in [patch, *(updates if isinstance(updates, list) else [])]:
        if not isinstance(update, dict) or not isinstance(update.get("id"), str):
            continue
        message = messages.get(update["id"])
        if message is not None and "content" in update:
            message["content"] = update["content"]
    removals = patch.get("removeIds", [])
    if isinstance(removals, list):
        for key in removals:
            if isinstance(key, str):
                messages.pop(key, None)
    order = patch.get("orderIds", [])
    if isinstance(order, list):
        for key in order:
            if isinstance(key, str) and key in messages:
                messages[key] = messages.pop(key)


def _project_records(
    root: Path, project: Path, cwd: str, budget: _ScanBudget,
) -> tuple[list[SessionRecord], bool, bool]:
    found: list[SessionRecord] = []
    uncertain = False
    directory = project / "chats"
    if directory.resolve() != directory:
        raise ValueError("Gemini chat directory is redirected")
    try:
        with os.scandir(directory) as files:
            for index, file in enumerate(files):
                if index >= _MAX_FILES:
                    raise ValueError("Gemini chat directory exceeds the scan budget")
                if not file.name.startswith("session-") or Path(file.name).suffix not in (".json", ".jsonl"):
                    continue
                try:
                    record = _recording(Path(file.path), cwd, root, budget)
                except _ScanBudgetExceeded:
                    return found, True, True
                except (OSError, ValueError, RecursionError):
                    uncertain = True
                    continue
                if record:
                    found.append(record)
    except FileNotFoundError:
        pass
    return found, uncertain, False


def read_gemini_sessions(
    home: Path, env: Mapping[str, str] | None = None,
) -> list[SessionRecord]:
    """Read the active Gemini runtime store without invoking Gemini."""
    records: list[SessionRecord] = []
    budget = _ScanBudget(_MAX_SCAN_BYTES)
    exhausted = False
    try:
        root = _runtime(home, env)
        registry = _registry(root, budget)
        temp = root / "tmp"
        if temp.resolve() != temp:
            return []
        for index, project in enumerate(temp.iterdir()):
            if index >= _MAX_FILES:
                return []
            if not _SLUG.fullmatch(project.name):
                continue
            try:
                owners = _owners(root, project, registry, budget)
                if len(owners) != 1:
                    continue
                cwd = next(iter(owners))
                mapped_slug = registry.get(cwd)
                selectable_project = mapped_slug == project.name
                if not mapped_slug:
                    selectable_project = _marker_projects(root, cwd, budget) == {project.name}
                if mapped_slug and project.name == _hash(cwd):
                    destination = temp / mapped_slug
                    # Gemini migrates the legacy directory only into an empty slug.
                    if destination.resolve() == destination:
                        destination_owners = _owners(root, destination, registry, budget)
                        selectable_project = destination_owners == {cwd} and (
                            not destination.exists()
                            or all(entry.name == ".project_root" for entry in destination.iterdir())
                        )
                can_select = (
                    selectable_project and Path(cwd).is_dir()
                    and Path(cwd).resolve() == Path(cwd)
                )
                found, uncertain, exhausted = _project_records(root, project, cwd, budget)
                records.extend(
                    row if can_select and not uncertain
                    else replace(row, unavailable_reason=_UNAVAILABLE)
                    for row in found
                )
                if exhausted:
                    break
            except (OSError, ValueError, RuntimeError):
                continue
    except _ScanBudgetExceeded:
        exhausted = True
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        return []
    grouped: dict[str, list[SessionRecord]] = {}
    for row in records:
        if exhausted:
            row = replace(row, unavailable_reason="Gemini history scan exceeded its total read budget.")
        grouped.setdefault(row.session_id, []).append(row)
    results = []
    for rows in grouped.values():
        selectable = [row for row in rows if not row.unavailable_reason]
        if len(selectable) == 1 and all(row.cwd == selectable[0].cwd for row in rows):
            results.append(selectable[0])
        else:
            row = min(rows, key=lambda row: row.source_path)
            results.append(
                replace(row, unavailable_reason=row.unavailable_reason or _UNAVAILABLE)
            )
    return results


def resolve_gemini_history(
    record: SessionRecord, home: Path, env: Mapping[str, str] | None = None,
) -> SessionRecord | None:
    """Revalidate the selected full UUID, project, profile, and recording path."""
    if record.tool != "gemini" or record.unavailable_reason:
        return None
    for candidate in read_gemini_sessions(home, env):
        if (
            candidate.session_id == record.session_id and candidate.store == record.store
            and candidate.cwd == record.cwd and candidate.source_path == record.source_path
            and not candidate.unavailable_reason
        ):
            return candidate
    return None

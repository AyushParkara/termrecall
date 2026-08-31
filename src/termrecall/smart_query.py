# SPDX-License-Identifier: GPL-3.0-or-later
"""Forgiving query, filtering, sorting, and pagination for session discovery."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, time, timedelta, timezone
from typing import Sequence

from termrecall.backends import RestoreCandidate


@dataclass(frozen=True, slots=True)
class SessionQuery:
    tool: str | None = None
    text: str = ""
    after: datetime | None = None
    before: datetime | None = None
    sort: str = "newest"


def _date(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=datetime.now().astimezone().tzinfo)
    except ValueError:
        return None


def parse_query(raw: str, *, now: datetime | None = None, known_tools: set[str] | None = None) -> SessionQuery:
    # Date words are user-facing, so interpret them in the user's local
    # timezone rather than UTC.  Timestamps from stores remain comparable
    # because aware datetimes compare across timezones correctly.
    now = now or datetime.now().astimezone()
    tokens = raw.casefold().split()
    tools = {x.casefold() for x in (known_tools or {"pi", "codex", "claude", "hermes", "opencode"})}
    tool = next((token for token in tokens if token in tools), None)
    after = before = None
    text: list[str] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        bare_date = _date(token)
        if bare_date is not None:
            after, before = bare_date, bare_date + timedelta(days=1)
            index += 1
            continue
        if token in {"after", "since", "from"} and index + 1 < len(tokens):
            after = _date(tokens[index + 1]); index += 2; continue
        if token in {"before", "until", "to"} and index + 1 < len(tokens):
            parsed = _date(tokens[index + 1]); before = parsed + timedelta(days=1) if parsed else None; index += 2; continue
        if token == "today":
            start = datetime.combine(now.date(), time.min, tzinfo=now.tzinfo); after, before = start, start + timedelta(days=1)
        elif token == "yesterday":
            end = datetime.combine(now.date(), time.min, tzinfo=now.tzinfo); after, before = end - timedelta(days=1), end
        elif token not in tools and token not in {"newest", "oldest", "tool", "directory", "activity", "sort"}:
            text.append(token)
        index += 1
    sort = next((token for token in tokens if token in {"newest", "oldest", "tool", "directory", "activity"}), "newest")
    return SessionQuery(tool, " ".join(text), after, before, sort)


def _activity(row: RestoreCandidate) -> datetime | None:
    try:
        value = datetime.fromisoformat(row.last_activity.replace("Z", "+00:00"))
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError): return None


def apply_query(rows: Sequence[RestoreCandidate], query: SessionQuery) -> list[RestoreCandidate]:
    result = []
    for row in rows:
        if query.tool and row.tool.casefold() != query.tool: continue
        haystack = " ".join((row.tool, row.cwd, row.session_id, row.summary)).casefold()
        if query.text and any(part not in haystack for part in query.text.split()): continue
        activity = _activity(row)
        if query.after and (activity is None or activity < query.after): continue
        if query.before and (activity is None or activity >= query.before): continue
        result.append(row)
    if query.sort == "oldest": result.sort(key=lambda row: row.last_activity or "")
    elif query.sort == "tool": result.sort(key=lambda row: (row.tool.casefold(), row.last_activity or ""))
    elif query.sort == "directory": result.sort(key=lambda row: (row.cwd.casefold(), row.last_activity or ""))
    else: result.sort(key=lambda row: row.last_activity or "", reverse=True)
    return result


def paginate(rows: Sequence[RestoreCandidate], *, page: int, page_size: int = 15) -> tuple[list[RestoreCandidate], int]:
    page_size = max(1, page_size); page = max(1, page); start = (page - 1) * page_size
    return list(rows[start:start + page_size]), len(rows)

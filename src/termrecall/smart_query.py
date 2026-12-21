# SPDX-License-Identifier: GPL-3.0-or-later
"""Forgiving query, filtering, sorting, and pagination for session discovery.

Date words are interpreted in the user's *local* calendar, so ``yesterday``
means the local yesterday even across a DST boundary (each local midnight is
computed with that day's UTC offset, never ``midnight + 24h``).  Row activity
is compared as a normalized, timezone-aware UTC instant, so a stored offset
like ``+05:00`` cannot reverse a naive string sort.  Rows whose activity is
unknown stay visible in unfiltered views but are excluded from bounded date
queries, because their place on the calendar is not trustworthy.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, time, timedelta, timezone
from typing import Sequence

from termrecall.backends import RestoreCandidate, order_candidates
from termrecall.sessions import parse_activity


@dataclass(frozen=True, slots=True)
class SessionQuery:
    tool: str | None = None
    text: str = ""
    after: datetime | None = None
    before: datetime | None = None
    sort: str = "newest"


def _zone(now: datetime | None) -> timezone | None:
    if now is None:
        return None
    return now.tzinfo


def _local_midnight(day, tz) -> datetime:
    """Local midnight for ``day`` in ``tz`` (DST-correct per calendar day)."""
    start = datetime.combine(day, time.min)
    if tz is None:
        return start.astimezone()
    return start.replace(tzinfo=tz)


def _next_local_day(day, tz) -> datetime:
    """Local midnight of the calendar day after ``day``."""
    return _local_midnight(day + timedelta(days=1), tz)


def _date(value: str, tz=None) -> datetime | None:
    try:
        day = datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError:
        return None
    return _local_midnight(day, tz)


_SORTS = frozenset({"newest", "oldest", "tool", "directory", "activity"})
_AFTER_WORDS = frozenset({"after", "since", "from"})
_BEFORE_WORDS = frozenset({"before", "until", "to"})


def parse_query(raw: str, *, now: datetime | None = None, known_tools: set[str] | None = None) -> SessionQuery:
    # Date words are user-facing, so interpret them in the user's local
    # timezone rather than UTC.  Timestamps from stores remain comparable
    # because aware datetimes compare across timezones correctly.
    if now is None:
        now = datetime.now().astimezone()
        # Resolve each calendar day against the live local zone rather than
        # freezing today's UTC offset; a fixed offset would miss a DST change
        # between the queried day and today.
        tz = None
    else:
        tz = now.tzinfo
    tokens = raw.casefold().split()
    from termrecall.adapters.resume import NATIVE_HISTORY_TOOLS

    tools = {x.casefold() for x in (known_tools or NATIVE_HISTORY_TOOLS)}
    tool: str | None = None
    sort: str | None = None
    after = before = None
    text: list[str] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        # Quoted words are always literal search text ("pi", 'newest').
        if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
            if literal := token[1:-1]:
                text.append(literal)
            index += 1
            continue
        # Explicit operators: tool:pi, sort:oldest, after:2026-11-01, before:2026-11-30.
        key, sep, value = token.partition(":")
        if sep and value:
            if key == "tool":
                tool = value; index += 1; continue
            if key == "sort" and value in _SORTS:
                sort = value; index += 1; continue
            if key in _AFTER_WORDS and (parsed := _date(value, tz)) is not None:
                after = parsed; index += 1; continue
            if key in _BEFORE_WORDS and (parsed := _date(value, tz)) is not None:
                before = _next_local_day(parsed.date(), tz); index += 1; continue
        bare_date = _date(token, tz)
        if bare_date is not None:
            after, before = bare_date, _next_local_day(bare_date.date(), tz)
            index += 1
            continue
        # Date words only act as operators when a date follows; otherwise
        # "migrate to postgres" keeps every word as search text.
        following = _date(tokens[index + 1], tz) if index + 1 < len(tokens) else None
        if token in _AFTER_WORDS and following is not None:
            after = following; index += 2; continue
        if token in _BEFORE_WORDS and following is not None:
            before = _next_local_day(following.date(), tz); index += 2; continue
        if token == "today":
            start = _local_midnight(now.date(), tz); after, before = start, _next_local_day(now.date(), tz)
        elif token == "yesterday":
            yesterday = now.date() - timedelta(days=1)
            after, before = _local_midnight(yesterday, tz), _local_midnight(now.date(), tz)
        elif token in tools and tool is None:
            tool = token
        elif token in _SORTS and sort is None:
            sort = token
        elif token != "sort":
            text.append(token)
        index += 1
    sort = sort or "newest"
    return SessionQuery(tool, " ".join(text), after, before, sort)


def _activity(row: RestoreCandidate) -> datetime | None:
    return parse_activity(row.last_activity)


def _activity_ms(row: RestoreCandidate) -> float:
    value = _activity(row)
    return value.timestamp() if value is not None else float("-inf")


def apply_query(rows: Sequence[RestoreCandidate], query: SessionQuery) -> list[RestoreCandidate]:
    result = []
    for row in rows:
        if query.tool and row.tool.casefold() != query.tool: continue
        haystack = " ".join((row.tool, row.cwd, row.session_id, row.summary, row.title)).casefold()
        if query.text and any(part not in haystack for part in query.text.split()): continue
        activity = _activity(row)
        # Unknown activity stays visible unless a date bound is requested.
        if query.after is not None and (activity is None or activity < query.after): continue
        if query.before is not None and (activity is None or activity >= query.before): continue
        result.append(row)
    if query.sort == "oldest": result.sort(key=_activity_ms)
    elif query.sort == "tool": result.sort(key=lambda row: (row.tool.casefold(), -_activity_ms(row)))
    elif query.sort == "directory": result.sort(key=lambda row: (row.cwd.casefold(), -_activity_ms(row)))
    else: result = order_candidates(result)
    return result


def paginate(rows: Sequence[RestoreCandidate], *, page: int, page_size: int = 15) -> tuple[list[RestoreCandidate], int]:
    page_size = max(1, page_size); page = max(1, page); start = (page - 1) * page_size
    return list(rows[start:start + page_size]), len(rows)

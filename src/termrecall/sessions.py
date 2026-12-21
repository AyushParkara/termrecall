# SPDX-License-Identifier: GPL-3.0-or-later
"""Universal session-store readers for agent CLI tools.

Each reader introspects a tool's on-disk session store and returns a list of
``SessionRecord`` objects.  A record carries an explicit identity -- tool,
catalog source/store (profile root) and the tool's own native session ID --
plus the recorded working directory, a bounded preview, and verified activity
timestamps normalized to timezone-aware UTC.

Store coverage (read-only, no tool subprocess for reading):

  - codex:   ``~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`` (``session_meta``),
             ``~/.codex/archived_sessions/rollout-*.jsonl[.zst]`` and the local
             ``state_*.sqlite`` thread index when its schema is recognized.
  - pi:      ``<agent-dir>/sessions/<cwd-slug>/*.jsonl`` *and* a configured
             session directory (``--session-dir`` is a CLI-only override;
             ``PI_CODING_AGENT_SESSION_DIR`` and the ``sessionDir`` setting are
             discovered).  Session IDs come from the session header, so custom
             ``--session-id`` values work, not just UUID filenames.
  - opencode: ``~/.local/share/opencode/opencode.db`` (session table)
  - hermes:   ``~/.hermes/state.db`` (sessions table)
  - claude:   ``~/.claude/projects/<cwd-slug>/<uuid>.jsonl`` (Claude Code; the
              file name is the ``claude --resume`` ID; sub-agent and memory
              files below the project directories are ignored)

Timestamp policy: activity is taken from authoritative metadata (session
header / index row) or from the last valid record found by a bounded *tail*
scan, so a session that appended thousands of records after the first scan
window still reports its real last activity.  Unparseable or missing
timestamps stay ``""`` ("unknown"); callers keep such rows visible but exclude
them from bounded date queries.  Offsets are normalized to UTC so string
comparison can never reorder timestamps.

Previews (the first real user prompt and the session name) are read by a
separate bounded *head* scan, are single-line, and have terminal control
characters removed.  Full transcripts are never copied out of the store.

Each reader is a pure function over the filesystem/DB (plus injected
environment mappings); no agent subprocess is invoked.
"""

from __future__ import annotations

from contextlib import nullcontext
import json
import os
import re
import shlex
import sqlite3
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path
from threading import Lock
from typing import BinaryIO, Iterable, Iterator, Mapping, Protocol


_UTC = timezone.utc

# ---------------------------------------------------------------------------
# Scan budgets
# ---------------------------------------------------------------------------

# Head scan: bounded preview + identity discovery.  Byte *and* record budgets
# keep a pathological file cheap while still finding a prompt that appears
# after many short metadata records.
_HEAD_SCAN_RECORDS = 2000
_HEAD_SCAN_BYTES = 512 * 1024
_HEAD_LINE_MAX_BYTES = 256 * 1024

# Tail scan: bounded last-activity discovery.  The window doubles up to the
# maximum so a long final record is still read.
_TAIL_CHUNK_BYTES = 64 * 1024
_TAIL_MAX_BYTES = 4 * 1024 * 1024

_PREVIEW_MAX_CHARS = 160
_ID_MAX_CHARS = 128
# Hard cap on session files read per store root (pathological trees).
_MAX_FILES_PER_STORE = 5000
# Stores that hit the cap during the last ``list_sessions`` call, as
# (store path, files kept, files found).
_TRUNCATED_STORES: list[tuple[str, int, int]] = []


def truncated_stores() -> list[tuple[str, int, int]]:
    """Stores whose oldest files were left out by the last scan."""
    return list(_TRUNCATED_STORES)


def _newest_files(paths: Iterable[Path], store: Path) -> list[Path]:
    """Keep the newest ``_MAX_FILES_PER_STORE`` files by modification time.

    Directory order is arbitrary, so capping before sorting could drop the
    newest conversations.  The walk itself stays bounded for pathological trees.
    """
    found = list(islice(paths, _MAX_FILES_PER_STORE * 20))
    if len(found) <= _MAX_FILES_PER_STORE:
        return found

    def modified(path: Path) -> float:
        try:
            return path.stat().st_mtime
        except OSError:
            return float("-inf")

    found.sort(key=modified, reverse=True)
    _TRUNCATED_STORES.append((str(store), _MAX_FILES_PER_STORE, len(found)))
    return found[:_MAX_FILES_PER_STORE]


@dataclass(frozen=True, slots=True)
class SessionRecord:
    """One session discovered in a tool's session store.

    ``tool`` + ``store`` + ``session_id`` is the full composite identity.  The
    native ``session_id`` is never truncated; two IDs that share a prefix stay
    distinct, and the same ID found in two stores (profiles) stays distinct
    because ``store`` differs.
    """

    tool: str            # e.g. "codex"
    session_id: str      # the tool's own native session identifier
    cwd: str             # absolute working directory the session ran in
    title: str = ""      # human-readable name/summary (may be "")
    summary: str = ""    # bounded preview: first real user prompt (may be "")
    first_activity: str = ""  # normalized UTC ISO-8601, or "" when unknown
    last_activity: str = ""   # normalized UTC ISO-8601, or "" when unknown
    record_count: int = 0     # records inspected by the bounded head scan
    source_path: str = ""     # path to the store entry (file or db)
    store: str = ""           # catalog source/profile identity ("default" or path)
    activity_verified: bool = True  # False when no timestamp could be parsed
    unavailable_reason: str = ""
    provider_argv: tuple[str, ...] = ()  # from an explicitly configured history provider


class HomeResolver(Protocol):
    def __call__(self) -> Path: ...


def _default_home() -> Path:
    return Path.home()


def item_id_for(tool: str, store: str, session_id: str) -> str:
    """Build the stable composite selection identity for one catalog entry."""
    return f"{tool}:{store or 'default'}:{session_id}"


# ---------------------------------------------------------------------------
# Timestamp normalization
# ---------------------------------------------------------------------------

_EPOCH_RE = re.compile(r"\d{10}(?:\d{1,6})?")
_TIMESTAMP_KEYS = ("timestamp", "updated_at", "updatedAt", "time_updated", "time", "created_at")


def parse_activity(value: object) -> datetime | None:
    """Parse a stored timestamp into an aware UTC datetime, or ``None``.

    Accepts ISO-8601 strings with ``Z`` or numeric offsets, naive strings
    (treated as UTC), and epoch numbers in seconds or milliseconds (including
    digit-only strings, which SQLite-backed stores often yield).
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=_UTC)
        try:
            return value.astimezone(_UTC)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, (int, float)):
        return _epoch(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if _EPOCH_RE.fullmatch(text):
            try:
                return _epoch(int(text))
            except ValueError:
                return None
        candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=_UTC)
        try:
            return parsed.astimezone(_UTC)
        except (OverflowError, OSError, ValueError):
            return None
    return None


def _epoch(value: int | float) -> datetime | None:
    try:
        magnitude = abs(float(value))
        seconds = value / 1000.0 if magnitude >= 1e11 else float(value)
        return datetime.fromtimestamp(seconds, tz=_UTC)
    except (OverflowError, OSError, ValueError):
        return None


def normalize_activity(value: object) -> str:
    """Return a canonical ISO-8601 UTC string, or ``""``."""
    parsed = parse_activity(value)
    if parsed is None:
        return ""
    return parsed.isoformat().replace("+00:00", "Z")


def _latest_activity(first: str, second: str) -> str:
    """Return whichever normalized timestamp is later (either may be "")."""
    left, right = parse_activity(first), parse_activity(second)
    if left is None:
        return normalize_activity(second)
    if right is None:
        return normalize_activity(first)
    return normalize_activity(max(left, right))


# ---------------------------------------------------------------------------
# Bounded file scanning
# ---------------------------------------------------------------------------

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_WHITESPACE_RE = re.compile(r"\s+")


def _iter_head_lines(handle) -> Iterator[bytes]:
    """Yield complete lines from a bounded head scan, skipping oversized ones."""
    remaining = _HEAD_SCAN_BYTES
    for _ in range(_HEAD_SCAN_RECORDS):
        if remaining <= 0:
            return
        limit = min(remaining, _HEAD_LINE_MAX_BYTES)
        line = handle.readline(limit)
        if not line:
            return
        remaining -= len(line)
        if line.endswith(b"\n") or len(line) < limit:
            yield line
            continue
        # Oversized record: charge the bytes discarded from it to the same budget.
        while remaining > 0:
            chunk = handle.readline(min(remaining, _HEAD_LINE_MAX_BYTES))
            if not chunk:
                return
            remaining -= len(chunk)
            if chunk.endswith(b"\n"):
                break


def _record_timestamp(record: Mapping[str, object]) -> datetime | None:
    """Latest trustworthy timestamp inside one JSONL record."""
    message = record.get("message")
    if isinstance(message, Mapping) and message.get("role") in ("user", "assistant"):
        parsed = parse_activity(message.get("timestamp"))
        if parsed is not None:
            return parsed
    for key in _TIMESTAMP_KEYS:
        if key in record:
            parsed = parse_activity(record.get(key))
            if parsed is not None:
                return parsed
    payload = record.get("payload")
    if isinstance(payload, Mapping):
        for key in _TIMESTAMP_KEYS:
            if key in payload:
                parsed = parse_activity(payload.get(key))
                if parsed is not None:
                    return parsed
    return None


def _pi_message_timestamp(record: Mapping[str, object]) -> datetime | None:
    message = record.get("message")
    if record.get("type") != "message" or not isinstance(message, Mapping):
        return None
    if message.get("role") not in ("user", "assistant"):
        return None
    return parse_activity(message.get("timestamp")) or parse_activity(record.get("timestamp"))


def _pi_session_title(record: Mapping[str, object]) -> str | None:
    if record.get("type") == "session_info":
        name = record.get("name")
        return clean_preview(name) if isinstance(name, str) else ""
    return None


def _scan_tail(path: Path, *, pi: bool = False, stream: BinaryIO | None = None) -> tuple[str, str | None]:
    """Read last activity and, for Pi, any session rename in a bounded tail."""
    try:
        size = (os.fstat(stream.fileno()) if stream is not None else path.stat()).st_size
    except OSError:
        return "", None
    window = _TAIL_CHUNK_BYTES
    while True:
        start = max(0, size - window)
        try:
            with (nullcontext(stream) if stream is not None else path.open("rb")) as handle:
                handle.seek(start)
                data = handle.read(size - start)
        except OSError:
            return "", None
        lines = data.split(b"\n")
        complete = start == 0
        if not complete:
            lines = lines[1:]  # window began mid-record
        activity = None
        title = None
        for raw in reversed(lines):
            raw = raw.strip()
            if not raw:
                continue
            try:
                record = json.loads(raw)
            except (ValueError, RecursionError):
                continue
            if not isinstance(record, Mapping):
                continue
            if pi:
                if title is None:
                    title = _pi_session_title(record)
                parsed = _pi_message_timestamp(record)
                if parsed is not None and (activity is None or parsed > activity):
                    activity = parsed
                continue
            parsed = _record_timestamp(record)
            if parsed is not None:
                return normalize_activity(parsed), None
        if activity is not None or complete or window >= _TAIL_MAX_BYTES:
            return normalize_activity(activity), title
        window = min(window * 2, _TAIL_MAX_BYTES)


def last_activity_from_tail(path: Path) -> str:
    """Return the last parseable activity timestamp in a bounded JSONL tail."""
    return _scan_tail(path)[0]


def _extract_text(value: object) -> str:
    """Pull a human-readable text string out of a content field (str or list)."""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if isinstance(item, dict):
                text = item.get("text") or item.get("input_text")
                if isinstance(text, str):
                    parts.append(text)
        return " ".join(parts)
    return ""


def _is_real_prompt(text: str) -> bool:
    """Heuristic: skip tool-generated context/preamble blocks.

    Skips environment wrappers (``<environment_context``), any other XML-ish
    tool preambles (leading ``<``), and known codex internal preambles about
    agent history, so the summary is the first genuine user instruction.
    """
    if not text:
        return False
    stripped = text.lstrip()
    if stripped.startswith("<environment_context") or stripped.startswith("<"):
        return False
    # codex injects an agent-history preamble on subagent/assess turns.
    lower = stripped[:80].casefold()
    if lower.startswith("the following is the codex agent history"):
        return False
    if lower.startswith("the following is the"):
        return False
    # Skip empty/whitespace or pure-metadata.
    return len(stripped.strip()) >= 3


def clean_preview(text: str) -> str:
    """Bound a preview to one line with no terminal control characters."""
    if not text:
        return ""
    stripped = _CONTROL_RE.sub(" ", text)
    collapsed = _WHITESPACE_RE.sub(" ", stripped).strip()
    return collapsed[:_PREVIEW_MAX_CHARS]


# ---------------------------------------------------------------------------
# Head scan (identity + bounded preview)
# ---------------------------------------------------------------------------

_ID_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*")
_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I
)
_CWD_KEYS = ("cwd", "directory", "workdir", "project_path")


@dataclass(frozen=True, slots=True)
class _Head:
    """Identity, preview and creation time extracted from the head of a file."""

    native_id: str = ""
    uuid_id: str = ""
    cwd: str = ""
    summary: str = ""
    title: str = ""
    first_activity: str = ""
    record_count: int = 0
    header_id: str = ""
    message_activity: str = ""
    # True when a record in the head has a user or assistant role, which is
    # the evidence generic discovery needs before calling a file a conversation.
    conversation: bool = False


def _plausible_id(value: object) -> str:
    if isinstance(value, str) and 0 < len(value) <= _ID_MAX_CHARS and _ID_TOKEN_RE.fullmatch(value):
        return value
    return ""


def _absolute_cwd(value: object) -> str:
    if not isinstance(value, str):
        return ""
    if value.startswith("file://"):
        value = value[len("file://"):]
    return value if value.startswith("/") else ""


def _record_role(record: Mapping[str, object], payload: Mapping[str, object]) -> str:
    role = payload.get("role") or record.get("role")
    if role is None:
        message = record.get("message")
        if isinstance(message, Mapping):
            role = message.get("role")
    if role is None and record.get("type") == "user":
        role = "user"
    return role if isinstance(role, str) else ""


def _record_text(record: Mapping[str, object], payload: Mapping[str, object]) -> str:
    text = _extract_text(payload.get("content"))
    if not text:
        message = record.get("message")
        if isinstance(message, Mapping):
            text = _extract_text(message.get("content"))
            if not text:
                text = _extract_text(message.get("text"))
    return text


def _scan_head(path: Path, *, pi: bool = False, stream: BinaryIO | None = None) -> _Head:
    """Read identity, preview and creation time from a bounded file prefix."""
    native_id = ""
    header_id = ""
    uuid_id = ""
    cwd = ""
    summary = ""
    title = ""
    first_activity = ""
    message_activity = None
    count = 0
    conversation = False
    try:
        with (nullcontext(stream) if stream is not None else path.open("rb")) as handle:
            for raw in _iter_head_lines(handle):
                count += 1
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    record = json.loads(raw)
                except (ValueError, RecursionError):
                    continue
                if not isinstance(record, dict):
                    continue
                payload = record.get("payload")
                payload = payload if isinstance(payload, dict) else record
                record_type = record.get("type")

                # Session header/meta: authoritative native id, cwd, title.
                if record_type == "session" or (
                    not pi and record_type in ("session_meta", "session_info")
                ):
                    nested = payload.get("payload") if isinstance(payload.get("payload"), dict) else {}
                    for source in (payload, nested):
                        identifier = source.get("id") or source.get("sessionId") or source.get("session_id")
                        if not header_id:
                            header_id = _plausible_id(identifier)
                        if not cwd:
                            cwd = _absolute_cwd(source.get("cwd"))
                    if not title:
                        name = payload.get("thread_name") or payload.get("name") or record.get("name")
                        if isinstance(name, str) and name.strip():
                            title = clean_preview(name)
                    stamp = payload.get("timestamp") or record.get("timestamp")
                    if not first_activity:
                        first_activity = normalize_activity(stamp)

                if not native_id:
                    identifier = payload.get("sessionId") or payload.get("session_id") or payload.get("id")
                    native_id = header_id or _plausible_id(identifier)
                if _UUID_RE.fullmatch(native_id) and not uuid_id:
                    uuid_id = native_id
                nested = payload.get("payload") if isinstance(payload.get("payload"), dict) else {}
                if not uuid_id and isinstance(nested.get("id"), str) and _UUID_RE.fullmatch(nested["id"]):
                    uuid_id = nested["id"]
                if not cwd and not pi:
                    for key in _CWD_KEYS:
                        found = _absolute_cwd(payload.get(key))
                        if found:
                            cwd = found
                            break
                if not first_activity and not pi:
                    first_activity = normalize_activity(record.get("timestamp"))
                if pi:
                    pi_title = _pi_session_title(record)
                    if pi_title is not None:
                        title = pi_title
                    activity = _pi_message_timestamp(record)
                    if activity is not None and (message_activity is None or activity > message_activity):
                        message_activity = activity
                role = _record_role(record, payload)
                if role in ("user", "assistant"):
                    conversation = True
                # Preview: the first genuine user prompt.
                if not summary and role == "user":
                    text = _record_text(record, payload)
                    if _is_real_prompt(text):
                        summary = clean_preview(text)
    except OSError:
        pass
    return _Head(
        native_id, uuid_id, cwd, summary, title, first_activity, count, header_id,
        normalize_activity(message_activity), conversation,
    )


def _file_record(
    tool: str,
    *,
    path: Path,
    store: str,
    session_id: str,
    cwd: str,
    title: str = "",
    head: _Head | None = None,
) -> SessionRecord:
    """Build a ``SessionRecord`` for one JSONL session file."""
    pi = tool == "pi"
    if head is None:
        head = _scan_head(path, pi=pi)
    resolved_id = head.header_id or session_id or head.native_id
    resolved_cwd = cwd or head.cwd
    last_activity, latest_title = _scan_tail(path, pi=pi)
    if pi:
        last_activity = _latest_activity(last_activity, head.message_activity)
        if not last_activity and head.header_id:
            last_activity = head.first_activity
    name = latest_title if latest_title is not None else head.title
    unavailable_reason = ""
    if pi and not head.header_id:
        unavailable_reason = "The Pi conversation file has no readable session header."
    elif pi and not head.cwd:
        unavailable_reason = "The Pi session header has no absolute working directory."
    return SessionRecord(
        tool=tool,
        session_id=resolved_id,
        cwd=resolved_cwd,
        title=title or name,
        summary=head.summary,
        first_activity=head.first_activity,
        last_activity=last_activity,
        record_count=head.record_count,
        source_path=str(path),
        store=store,
        activity_verified=bool(last_activity),
        unavailable_reason=unavailable_reason,
    )


# ---------------------------------------------------------------------------
# codex
# ---------------------------------------------------------------------------

_CODEX_DIR = ".codex"
_CODEX_SESSIONS_DIR = "sessions"
_CODEX_ARCHIVED_DIR = "archived_sessions"
_CODEX_INDEX_FILE = "session_index.jsonl"
_CODEX_STATE_DB_GLOB = "state_*.sqlite"
# rollout-<ISO-ts>-<uuid>.jsonl[.zst] — the UUID is the session id.
_CODEX_ROLLOUT_RE = re.compile(
    r"rollout-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}(?:-\d{3}Z?)?-?"
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
    r"\.jsonl(\.zst)?$"
)


def _read_codex_session_index(codex_home: Path) -> dict[str, dict[str, object]]:
    """Read ``session_index.jsonl`` (id -> thread name + updated_at)."""
    path = codex_home / _CODEX_INDEX_FILE
    index: dict[str, dict[str, object]] = {}
    try:
        with path.open("rb") as handle:
            for count, raw in enumerate(handle):
                if count >= 100_000:
                    break
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    record = json.loads(raw)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                if not isinstance(record, dict):
                    continue
                thread_id = _plausible_id(record.get("id"))
                if not thread_id:
                    continue
                name = record.get("thread_name")
                entry = index.setdefault(thread_id, {})
                if isinstance(name, str) and name.strip():
                    entry["title"] = clean_preview(name)
                updated = normalize_activity(record.get("updated_at"))
                if updated:
                    entry["last_activity"] = _latest_activity(
                        str(entry.get("last_activity") or ""), updated
                    )
    except OSError:
        return index
    return index


def _read_codex_threads_db(db: Path) -> list[dict[str, object]] | None:
    """Read the local ``threads`` table when its schema is recognized.

    Returns ``None`` for an unreadable database or an unrecognized (newer or
    older) schema, so an unsupported Codex version degrades to file readers.
    """
    try:
        conn = sqlite3.connect(db.absolute().as_uri() + "?mode=ro", uri=True, timeout=1.0)
    except sqlite3.Error:
        return None
    try:
        conn.row_factory = sqlite3.Row
        columns = {str(row[1]) for row in conn.execute("PRAGMA table_info(threads)")}
        if not {"id", "cwd"} <= columns:
            return None
        activity_columns = {"updated_at_ms", "recency_at_ms", "updated_at"} & columns
        if not activity_columns:
            return None
        wanted = (
            "id",
            "cwd",
            "title",
            "first_user_message",
            "archived",
            "created_at_ms",
            "updated_at_ms",
            "recency_at_ms",
            "updated_at",
            "rollout_path",
        )
        selected = ", ".join(column for column in wanted if column in columns)
        rows: list[dict[str, object]] = []
        for row in conn.execute(f"SELECT {selected} FROM threads"):
            thread_id = _plausible_id(row["id"])
            cwd = _absolute_cwd(row["cwd"])
            if not thread_id or not cwd:
                continue
            title = row["title"] if "title" in columns else None
            preview = row["first_user_message"] if "first_user_message" in columns else None
            archived = row["archived"] if "archived" in columns else None
            last = ""
            for column in ("updated_at_ms", "recency_at_ms", "updated_at"):
                if column in columns:
                    last = _latest_activity(last, normalize_activity(row[column]))
            created = normalize_activity(row["created_at_ms"]) if "created_at_ms" in columns else ""
            rows.append({
                "id": thread_id,
                "cwd": cwd,
                "title": clean_preview(title) if isinstance(title, str) else "",
                "summary": clean_preview(preview) if isinstance(preview, str) else "",
                "last_activity": last,
                "first_activity": created,
                "archived": bool(archived) if isinstance(archived, int) else archived is True,
                "rollout_path": str(row["rollout_path"]) if "rollout_path" in columns else "",
            })
        return rows
    except sqlite3.Error:
        return None
    finally:
        conn.close()


def _read_codex_index(codex_home: Path) -> dict[str, dict[str, object]]:
    """Merge the JSONL session index and recognized local thread databases."""
    index = _read_codex_session_index(codex_home)
    try:
        databases = sorted(codex_home.glob(_CODEX_STATE_DB_GLOB), reverse=True)
    except OSError:
        return index
    for db in databases:
        rows = _read_codex_threads_db(db)
        if not rows:
            continue
        for row in rows:
            entry = index.setdefault(str(row["id"]), {})
            if row["title"]:
                entry.setdefault("title", row["title"])
            if row["summary"]:
                entry.setdefault("summary", row["summary"])
            entry["cwd"] = entry.get("cwd") or row["cwd"]
            entry["archived"] = bool(row["archived"])
            entry["db"] = str(db)
            entry["last_activity"] = _latest_activity(
                str(entry.get("last_activity") or ""), str(row["last_activity"] or "")
            )
            if not entry.get("first_activity"):
                entry["first_activity"] = str(row.get("first_activity") or "")
    return index


def _with_codex_index(record: SessionRecord, meta: Mapping[str, object] | None) -> SessionRecord:
    if not meta:
        return record
    # The index/database name is authoritative; the rollout's own header name is
    # a fallback only.
    title = str(meta.get("title") or "") or record.title
    summary = record.summary or str(meta.get("summary") or "")
    last = _latest_activity(record.last_activity, str(meta.get("last_activity") or ""))
    first = record.first_activity or str(meta.get("first_activity") or "")
    return replace(
        record,
        title=title,
        summary=summary,
        first_activity=first,
        last_activity=last,
        activity_verified=bool(last),
    )


def _codex_archive_reason(session_id: str, codex_home: Path) -> str:
    command = shlex.join(("env", f"CODEX_HOME={codex_home}", "codex", "unarchive", session_id))
    return f"Archived in Codex. To resume, run {command}"


def _read_codex_sessions(home: Path, env: Mapping[str, str] | None = None) -> list[SessionRecord]:
    """Read codex rollout files (active + archived) with index metadata.

    The rollout's ``session_meta`` record supplies the native session ID and
    cwd; the bounded tail supplies last activity; ``session_index.jsonl`` and a
    recognized ``state_*.sqlite`` threads table supply authoritative names and
    recency, and expose archived threads whose rollout is compressed or gone.
    """
    configured = (env or {}).get("CODEX_HOME")
    try:
        codex_home = (Path(configured) if configured else home / _CODEX_DIR).resolve()
    except (OSError, RuntimeError):
        return []
    store = str(codex_home)
    index = _read_codex_index(codex_home)
    records: list[SessionRecord] = []
    seen: set[str] = set()

    roots = (
        ("sessions", codex_home / _CODEX_SESSIONS_DIR),
        ("archived", codex_home / _CODEX_ARCHIVED_DIR),
    )
    for section, root in roots:
        if not root.is_dir():
            continue
        try:
            paths = _newest_files(root.rglob("rollout-*.jsonl*"), root)
        except OSError:
            continue
        for path in paths:
            match = _CODEX_ROLLOUT_RE.search(path.name)
            if match is None or not path.is_file():
                continue
            file_session_id = match.group(1)
            meta = index.get(file_session_id)
            if path.name.endswith(".zst"):
                # Legacy compressed archive: identify it from the filename and
                # the index; the payload is not decompressed to build a record.
                if meta is None or meta.get("archived") is False:
                    continue
                if not str(meta.get("cwd") or "").startswith("/"):
                    continue
                record = SessionRecord(
                    tool="codex",
                    session_id=file_session_id,
                    cwd=str(meta.get("cwd") or ""),
                    title=str(meta.get("title") or ""),
                    summary=str(meta.get("summary") or ""),
                    first_activity=str(meta.get("first_activity") or ""),
                    last_activity=str(meta.get("last_activity") or ""),
                    record_count=0,
                    source_path=str(path),
                    store=store,
                    activity_verified=bool(meta.get("last_activity")),
                    unavailable_reason="No native Codex resume was verified for this compressed archive.",
                )
            else:
                record = _file_record(
                    "codex",
                    path=path,
                    store=store,
                    session_id=file_session_id,
                    cwd="",
                )
                meta = index.get(record.session_id)
                record = _with_codex_index(record, meta)
                if section == "archived" or (meta is not None and meta.get("archived")):
                    record = replace(
                        record, unavailable_reason=_codex_archive_reason(record.session_id, codex_home),
                    )
                if not record.cwd:
                    continue
            if record.session_id in seen:
                continue
            seen.add(record.session_id)
            records.append(record)

    # Threads known only to the index (pruned/projection-only or archived).
    for thread_id, meta in sorted(index.items()):
        if thread_id in seen:
            continue
        cwd = str(meta.get("cwd") or "")
        if not cwd.startswith("/"):
            continue
        last = str(meta.get("last_activity") or "")
        records.append(SessionRecord(
            tool="codex",
            session_id=thread_id,
            cwd=cwd,
            title=str(meta.get("title") or ""),
            summary=str(meta.get("summary") or ""),
            first_activity=str(meta.get("first_activity") or ""),
            last_activity=last,
            record_count=0,
            source_path=str(meta.get("db") or codex_home),
            store=store,
            activity_verified=bool(last),
            unavailable_reason="No readable Codex conversation file was found.",
        ))
        seen.add(thread_id)
    return records


# ---------------------------------------------------------------------------
# pi
# ---------------------------------------------------------------------------

_PI_AGENT_DIR = ".pi/agent"
# <ISO-ts>_<session-id>.jsonl — the id may be any native ID, not only a UUID.
_PI_SESSION_RE = re.compile(
    r"^(?P<stamp>\d{4}-\d{2}-\d{2}T[\d:.-]*Z?)_(?P<name>[^/]+)\.jsonl$"
)


def _slug_to_path(slug: str) -> str:
    """Convert a pi session-dir slug back to an absolute path.

    pi encodes ``/home/user/my dir`` as ``--home-user-my-dir--`` (leading ``--``,
    ``/`` → ``-``, trailing ``--``).  This reverses it.  The slug is ambiguous
    (``_`` and ``/`` both become ``-``), so the in-file cwd always wins.
    """
    s = slug
    if s.startswith("--"):
        s = s[2:]
    if s.endswith("--"):
        s = s[:-2]
    return "/" + s.replace("-", "/") if s else "/"


def _pi_settings_session_dir(agent_dir: Path) -> Path | None:
    """Read ``sessionDir`` from the pi settings file, when absolute."""
    path = agent_dir / "settings.json"
    try:
        if path.stat().st_size > 1024 * 1024:
            return None
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    value = payload.get("sessionDir")
    if not isinstance(value, str) or not value.strip():
        return None
    # Relative settings resolve against the invoking working directory, which
    # is unknown here; such a value is not discoverable.
    if not value.startswith("/"):
        return None
    return Path(value)


def discovery_env(
    home: Path,
    env: Mapping[str, str] | None = None,
) -> Mapping[str, str]:
    """Environment used to discover configured stores for ``home``.

    Ambient overrides describe the *real* profile; they
    must not leak into an explicitly supplied home (tests, imports, alternate
    profiles).  For the running user's home they are honoured, so configured
    pi stores are discoverable in production.
    """
    if env is not None:
        return env
    if _same_directory(home, _default_home()):
        return os.environ
    return {}


def _same_directory(first: Path, second: Path) -> bool:
    try:
        return first.expanduser().resolve() == second.expanduser().resolve()
    except (OSError, RuntimeError):
        return False


def pi_session_roots(
    home: Path,
    env: Mapping[str, str] | None = None,
) -> tuple[tuple[str, Path], ...]:
    """Discover pi session store roots in documented precedence order.

    ``--session-dir`` (a CLI argument) cannot be discovered from disk, so it
    stays an explicit, non-discoverable override.  The documented discoverable
    overrides are ``PI_CODING_AGENT_SESSION_DIR``, then the ``sessionDir``
    setting, then the default ``<agent dir>/sessions``.  The agent directory
    itself may be moved with ``PI_CODING_AGENT_DIR``.

    ``env`` is an explicit environment mapping; ``None`` means no environment
    overrides, which keeps a caller-supplied ``home`` hermetic.
    ``discovery_env`` applies that rule for a whole listing.
    """
    environ: Mapping[str, str] = {} if env is None else env
    agent_override = environ.get("PI_CODING_AGENT_DIR")
    agent_dir = Path(agent_override).expanduser() if agent_override else home / _PI_AGENT_DIR
    roots: list[tuple[str, Path]] = []
    seen: set[str] = set()

    def add(key: str, path: Path) -> None:
        try:
            canonical = path.expanduser().resolve()
        except (OSError, RuntimeError):
            canonical = path.expanduser()
        identity = str(canonical)
        if identity in seen:
            return
        seen.add(identity)
        roots.append((key if key == "default" else identity, canonical))

    env_dir = environ.get("PI_CODING_AGENT_SESSION_DIR")
    if env_dir:
        add(str(Path(env_dir).expanduser()), Path(env_dir))
    settings_dir = _pi_settings_session_dir(agent_dir)
    if settings_dir is not None:
        add(str(settings_dir), settings_dir)
    add("default", agent_dir / "sessions")
    return tuple(roots)


def _read_pi_sessions(
    home: Path,
    env: Mapping[str, str] | None = None,
) -> list[SessionRecord]:
    """Read every discovered pi store: default root plus configured roots.

    Each store is read independently; the in-file session header supplies the
    authoritative native ID and cwd, so custom ``--session-id`` values and
    directories whose slug is ambiguous are both handled correctly.
    """
    records: list[SessionRecord] = []
    seen: set[tuple[str, str]] = set()
    for store, root in pi_session_roots(home, env):
        if not root.is_dir():
            continue
        try:
            paths = _newest_files(root.rglob("*.jsonl"), root)
        except OSError:
            continue
        for path in paths:
            match = _PI_SESSION_RE.search(path.name)
            if match is None or not path.is_file():
                continue
            record = _file_record(
                "pi",
                path=path,
                store=store,
                session_id=match.group("name"),
                cwd="",
            )
            if not record.session_id:
                continue
            if not record.cwd:
                # Legacy/default layout fallback: the slug of the session dir.
                parent = path.parent
                if parent != root:
                    record = replace(record, cwd=_slug_to_path(parent.name))
            key = (record.store, record.session_id)
            if key in seen:
                continue
            seen.add(key)
            records.append(record)
    return records


# ---------------------------------------------------------------------------
# opencode
# ---------------------------------------------------------------------------

_OPENCODE_DB = "opencode/opencode.db"


def _read_opencode_sessions(home: Path, env: Mapping[str, str] | None = None) -> list[SessionRecord]:
    """Read OpenCode 1.18's session table and the legacy updated_at schema."""
    data_home = Path((env or {}).get("XDG_DATA_HOME", ""))
    if not data_home.is_absolute():
        data_home = home / ".local/share"
    db = data_home.resolve() / _OPENCODE_DB
    records: list[SessionRecord] = []
    if not db.is_file():
        return records
    try:
        conn = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=1.0)
    except sqlite3.Error:
        return records
    try:
        conn.row_factory = sqlite3.Row
        columns = {row[1] for row in conn.execute("PRAGMA table_info(session)")}
        if not {"id", "directory", "title"} <= columns:
            return []
        updated = "time_updated" if "time_updated" in columns else "updated_at"
        if updated not in columns:
            return []
        created = "time_created" if "time_created" in columns else "NULL"
        for row in conn.execute(f"SELECT id, directory, title, {updated} AS activity, {created} AS created FROM session"):
            session_id = _plausible_id(row["id"])
            cwd = _absolute_cwd(row["directory"])
            if not session_id or not cwd:
                continue
            activity = normalize_activity(row["activity"])
            records.append(SessionRecord(
                tool="opencode",
                session_id=session_id,
                cwd=cwd,
                title=clean_preview(str(row["title"] or "")),
                first_activity=normalize_activity(row["created"]),
                last_activity=activity,
                source_path=str(db),
                store=str(db),
                activity_verified=bool(activity),
            ))
    except (sqlite3.Error, OSError):
        return []
    finally:
        conn.close()
    return records


# ---------------------------------------------------------------------------
# hermes
# ---------------------------------------------------------------------------

_HERMES_DB = "state.db"
_HERMES_PROFILE_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


def _read_hermes_db(db: Path, store: str) -> list[SessionRecord]:
    records: list[SessionRecord] = []
    try:
        conn = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=1.0)
    except sqlite3.Error:
        return records
    try:
        conn.row_factory = sqlite3.Row
        columns = {row[1] for row in conn.execute("PRAGMA table_info(sessions)")}
        cwd_column = "cwd" if "cwd" in columns else "directory"
        updated = "last_activity_at" if "last_activity_at" in columns else "updated_at"
        if not {"id", "title", cwd_column, updated} <= columns:
            return []
        started = "s.started_at" if "started_at" in columns else "NULL"
        message_columns = {row[1] for row in conn.execute("PRAGMA table_info(messages)")}
        last_message = "NULL"
        if {"session_id", "timestamp"} <= message_columns:
            last_message = "(SELECT MAX(m.timestamp) FROM messages m WHERE m.session_id = s.id)"
        for row in conn.execute(
            f"SELECT s.id, s.{cwd_column} AS cwd, s.title, s.{updated} AS updated, "
            f"{started} AS created, {last_message} AS last_message FROM sessions s"
        ):
            session_id = _plausible_id(row["id"])
            cwd = _absolute_cwd(row["cwd"])
            if not session_id or not cwd:
                continue
            first = normalize_activity(row["created"])
            activity = _latest_activity(normalize_activity(row["updated"]), normalize_activity(row["last_message"])) or first
            records.append(SessionRecord(
                tool="hermes",
                session_id=session_id,
                cwd=cwd,
                title=clean_preview(str(row["title"] or "")),
                first_activity=first,
                last_activity=activity,
                source_path=str(db),
                store=store,
                activity_verified=bool(activity),
                unavailable_reason="Hermes treats this session ID as a resume shortcut." if session_id.casefold() == "latest" else "",
            ))
    except (sqlite3.Error, OSError):
        return []
    finally:
        conn.close()
    return records


def _read_hermes_sessions(home: Path, env: Mapping[str, str] | None = None) -> list[SessionRecord]:
    """Read supported Hermes schemas in the configured root and named profiles."""
    default = home / ".hermes"
    roots = [default]
    configured = (env or {}).get("HERMES_HOME")
    if configured:
        path = Path(configured).expanduser().absolute()
        root = path.parent.parent if path.parent.name == "profiles" else path
        roots.insert(0, root)

    records: list[SessionRecord] = []
    seen: set[str] = set()
    for root in roots:
        profiles = root / "profiles"
        try:
            homes = [root, *(
                path for path in profiles.iterdir()
                if path.name != "default" and _HERMES_PROFILE_RE.fullmatch(path.name)
                and not (profiles / ".deleted" / path.name).exists()
            )] if profiles.is_dir() else [root]
        except OSError:
            homes = [root]
        for directory in homes:
            db = (directory / _HERMES_DB).absolute()
            try:
                if not db.is_file():
                    continue
                store = str(db.resolve())
            except (OSError, RuntimeError):
                continue
            if store in seen:
                continue
            seen.add(store)
            records.extend(_read_hermes_db(db, store))
    return records


# ---------------------------------------------------------------------------
# claude (Claude Code)
# ---------------------------------------------------------------------------

_CLAUDE_PROJECTS_DIR = ".claude/projects"
_CLAUDE_SESSION_RE = re.compile(
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.jsonl", re.I
)
_CLAUDE_TITLE_TYPES = {"custom-title": "customTitle", "agent-name": "agentName"}


def _claude_slug(path: str) -> str:
    """Claude Code's project-directory name for a cwd (non-alphanumerics -> ``-``)."""
    return re.sub(r"[^A-Za-z0-9]", "-", path)


def _claude_project_cwd(path: Path, fallback: str) -> str:
    """Pick the recorded cwd that Claude Code will look the session up from.

    Sessions can ``cd`` mid-conversation, so the head holds several cwds; only
    the one whose slug names the project directory resumes the conversation.
    """
    first = ""
    try:
        with path.open("rb") as handle:
            for raw in _iter_head_lines(handle):
                try:
                    record = json.loads(raw)
                except (ValueError, RecursionError):
                    continue
                found = _absolute_cwd(record.get("cwd")) if isinstance(record, dict) else ""
                if not found:
                    continue
                if _claude_slug(found) == path.parent.name:
                    return found
                first = first or found
    except OSError:
        pass
    return first or fallback


def _claude_tail_title(path: Path) -> str:
    """Latest user-set session title from a bounded tail (``custom-title`` record)."""
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            handle.seek(max(0, size - _TAIL_CHUNK_BYTES))
            data = handle.read(_TAIL_CHUNK_BYTES)
    except OSError:
        return ""
    for raw in reversed(data.split(b"\n")):
        if b"-title" not in raw and b"agent-name" not in raw:
            continue
        try:
            record = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if isinstance(record, dict) and record.get("type") in _CLAUDE_TITLE_TYPES:
            name = record.get(_CLAUDE_TITLE_TYPES[record["type"]])
            if isinstance(name, str) and name.strip():
                return clean_preview(name)
    return ""


def _read_claude_sessions(home: Path, env: Mapping[str, str] | None = None) -> list[SessionRecord]:
    """Read Claude Code conversations (``projects/<slug>/<uuid>.jsonl``, read-only)."""
    # Only the default config dir: the resume command cannot carry a custom
    # CLAUDE_CONFIG_DIR, so a relocated store would resume nothing.
    root = home / _CLAUDE_PROJECTS_DIR
    records: list[SessionRecord] = []
    try:
        if not root.is_dir():
            return records
        project_dirs = [entry for entry in root.iterdir() if entry.is_dir()]
    except OSError:
        return records
    for project in project_dirs:
        try:
            paths = _newest_files(project.glob("*.jsonl"), project)
        except OSError:
            continue
        for path in paths:
            match = _CLAUDE_SESSION_RE.fullmatch(path.name)
            if match is None or not path.is_file():
                continue
            # The file name, not the in-file sessionId (forked files keep the
            # parent's), is what ``claude --resume`` accepts.
            session_id = match.group(1)
            record = _file_record("claude", path=path, store=str(root), session_id=session_id, cwd="")
            record = replace(
                record,
                session_id=session_id,
                cwd=_claude_project_cwd(path, record.cwd),
                title=_claude_tail_title(path) or record.title,
            )
            if not record.cwd:
                record = replace(record, unavailable_reason="The Claude Code conversation records no working directory.")
            records.append(record)
    return records


# ---------------------------------------------------------------------------
# Generic discovery engine (auto-detects unknown agent tools)
# ---------------------------------------------------------------------------

# Directories under ~ that are NOT agent session stores even if they look like
# one.  Explicitly-read stores are excluded so their sessions are never
# re-discovered with a different store identity.
_NON_AGENT_DOTDIRS = {
    ".cache", ".config", ".local", ".gnupg", ".ssh", ".bashrc",
    ".mozilla", ".thunderbird", ".steam", ".wine", ".npm", ".cargo",
    ".rustup", ".nvm", ".pyenv", ".rbenv", ".gradle", ".android", ".java",
    ".docker", ".vscode", ".idea", ".git", ".pip", ".conda", ".virtualenvs",
    ".fontconfig", ".pki", ".local/share", ".local/state",
    ".codex", ".pi", ".omp", ".hermes", ".opencode", ".claude", ".gemini", ".copilot", ".aider",
    # Editors, sandboxes and cloud CLIs that write JSONL logs, not conversations.
    ".vscode-server", ".vscode-oss",
    ".var", ".nix-profile", ".nix-defexpr", ".kube", ".aws", ".azure",
    ".terraform.d", ".minikube",
}
import time as _time

# Share the catalog scan between concurrent restores for the same cache key.
_SESSION_CACHE: dict[tuple, tuple[float, list[SessionRecord]]] = {}
_SESSION_CACHE_LOCK = Lock()
_SESSION_CACHE_TTL = 5.0  # seconds; a restore runs in well under this


def _discover_generic_sessions(home: Path, known_sources: set[Path]) -> list[SessionRecord]:
    """Auto-detect session stores for any agent tool under ~.

    Scans hidden directories (~/.<tool>/) for .jsonl files containing a UUID
    session id, reading the cwd from inside each file.  This discovers tools
    TermRecall has never heard of (claude-code, deepseek, gemini-cli, aider,
    etc.) as long as they store sessions as JSONL with an embedded session id
    and cwd.  No per-tool code is required.  Explicitly-supported stores are
    skipped: their readers supply a stable store identity.
    """
    records: list[SessionRecord] = []
    try:
        entries = list(home.iterdir())
    except OSError:
        return records
    for dotdir in entries:
        if not dotdir.is_dir() or not dotdir.name.startswith("."):
            continue
        if dotdir.name in _NON_AGENT_DOTDIRS:
            continue
        tool_name = dotdir.name[1:]  # strip leading "."
        # Skip very large dirs (avoid scanning .cache/.local subtrees that
        # slipped past the allowlist) and non-agent dirs.
        try:
            session_files = list(islice(dotdir.rglob("*.jsonl"), 2001))
        except OSError:
            continue
        if len(session_files) > 2000:
            continue
        for path in session_files:
            # Require a UUID in the filename or path (session-id-bearing file).
            if not _UUID_RE.search(str(path)) or not path.is_file():
                continue
            try:
                if path.resolve() in known_sources:
                    continue
            except (OSError, RuntimeError):
                continue
            head = _scan_head(path)
            if not head.conversation:
                # Logs, telemetry and caches carry a UUID and a cwd too; only
                # files with user or assistant messages are conversations.
                continue
            record = _file_record(
                tool_name,
                path=path,
                store="default",
                session_id="",
                cwd="",
                head=head,
            )
            if not record.session_id:
                match = _UUID_RE.search(path.name)
                if match is None:
                    continue
                record = replace(record, session_id=match.group(0))
            if not record.session_id:
                continue
            records.append(record)
    return records


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def _read_omp_sessions(home: Path, _env: Mapping[str, str] | None = None) -> list[SessionRecord]:
    from termrecall.lifecycle_fs import UnsafeLifecyclePath
    from termrecall.model import OmpBinding
    from termrecall.omp_capture import open_omp_transcript

    root = home / ".omp"
    stores = [root / "agent" / "sessions"]
    profiles = root / "profiles"
    try:
        if not root.is_symlink() and not profiles.is_symlink():
            stores.extend(
                profile / "agent" / "sessions"
                for profile in profiles.iterdir()
                if profile.name != "default" and not profile.is_symlink()
            )
    except OSError:
        pass
    records = []
    for store in stores:
        try:
            paths = sorted(islice(store.glob("*/*.jsonl"), _MAX_FILES_PER_STORE))
        except OSError:
            continue
        for path in paths:
            try:
                with open_omp_transcript(path, home) as (profile, header, title_record, stream):
                    binding = OmpBinding(header.get("id"), str(path))
                    cwd = header.get("cwd")
                    if not isinstance(cwd, str) or not cwd.startswith("/") or not cwd.isprintable():
                        continue
                    stream.seek(0)
                    head = _scan_head(path, pi=True, stream=stream)
                    tail, latest_title = _scan_tail(path, pi=True, stream=stream)
            except (OSError, UnsafeLifecyclePath, ValueError, RuntimeError, TypeError):
                continue
            first_activity = normalize_activity(header.get("timestamp"))
            last_activity = _latest_activity(tail, head.message_activity) or first_activity
            title = title_record.get("title", header.get("title"))
            if not isinstance(title, str):
                title = latest_title if latest_title is not None else head.title
            records.append(SessionRecord(
                tool="omp", session_id=binding.session_id, cwd=cwd, store=profile,
                source_path=str(path), title=clean_preview(title),
                summary=head.summary, record_count=head.record_count,
                first_activity=first_activity, last_activity=last_activity,
                activity_verified=bool(last_activity),
            ))
    return records


def _read_copilot_sessions(home: Path, env: Mapping[str, str]) -> list[SessionRecord]:
    from termrecall.copilot_history import iter_copilot_history

    return list(iter_copilot_history(home, env))


def _read_gemini_sessions(home: Path, env: Mapping[str, str]) -> list[SessionRecord]:
    from termrecall.gemini_history import read_gemini_sessions

    return read_gemini_sessions(home, env)


_READERS = {
    "codex": _read_codex_sessions,
    "copilot": _read_copilot_sessions,
    "gemini": _read_gemini_sessions,
    "pi": _read_pi_sessions,
    "omp": _read_omp_sessions,
    "opencode": _read_opencode_sessions,
    "hermes": _read_hermes_sessions,
    "claude": _read_claude_sessions,
}
BUILTIN_HISTORY_TOOLS = frozenset(_READERS) | {"aider"}


def configured_history(
    home: Path, env: Mapping[str, str] | None = None, *, tool: str | None = None,
) -> tuple[list[SessionRecord], dict[str, str]]:
    from termrecall.history_providers import configured_sessions

    return configured_sessions(home, discovery_env(home, env), set(BUILTIN_HISTORY_TOOLS), tool=tool)


def list_sessions(
    tool: str | None = None,
    *,
    home: HomeResolver = _default_home,
    env: Mapping[str, str] | None = None,
    project: Path | None = None,
) -> list[SessionRecord]:
    """Enumerate sessions across all supported tools (or one tool).

    Combines built-in and configured providers with best-effort discovery
    of compatible local transcripts. Identity
    is ``(tool, store, session_id)``: the same native ID in two profiles stays
    two rows, and a full ID is never truncated.  No agent subprocess is spawned.
    """
    home_path = home()
    _TRUNCATED_STORES.clear()
    effective_env = discovery_env(home_path, env)
    tools = [tool] if tool else list(_READERS)
    records: list[SessionRecord] = []
    seen: set[tuple[str, str, str]] = set()

    def add(record: SessionRecord) -> None:
        key = (record.tool, record.store, record.session_id)
        if key in seen:
            return
        seen.add(key)
        records.append(record)

    for name in tools:
        reader = _READERS.get(name)
        if reader is None:
            continue
        try:
            found = reader(home_path, effective_env)
        except TypeError:  # defensive: reader without the env parameter
            found = reader(home_path)
        except (OSError, ValueError, sqlite3.Error):
            continue
        for record in found:
            add(record)
    configured, _ = configured_history(home_path, effective_env, tool=tool)
    for record in configured:
        add(record)
    # Generic discovery: only run when not filtered to a single known tool, so
    # unknown tools (claude, deepseek, gemini, aider, ...) are auto-detected.
    if tool is None:
        known_sources = {Path(record.source_path) for record in records if record.source_path}
        try:
            generic = _discover_generic_sessions(home_path, known_sources)
        except (OSError, ValueError):
            generic = []
        for record in generic:
            add(record)
    if tool in (None, "aider"):
        from termrecall.aider_history import read_aider_histories

        projects = [Path(record.cwd) for record in records if record.cwd]
        if project is None and effective_env is os.environ:
            try:
                project = Path.cwd()
            except OSError:
                pass
        if project is not None:
            projects.insert(0, project)
        for record in read_aider_histories(projects, effective_env):
            add(record)
    return records


def _list_sessions_cached(home_path: Path) -> list[SessionRecord]:
    """Reuse a full catalog scan across lookups for the same home.

    The key includes the home mtime and discovered Pi store roots.
    The TTL bounds staleness for writes inside an unchanged store.
    """
    try:
        mtime = home_path.stat().st_mtime
    except OSError:
        mtime = 0.0
    try:
        roots = tuple(f"{store}={path}" for store, path in pi_session_roots(home_path, discovery_env(home_path, None)))
    except (OSError, ValueError):
        roots = ()
    try:
        project = str(Path.cwd())
    except OSError:
        project = ""
    cache_key = (str(home_path), mtime, roots, project)
    with _SESSION_CACHE_LOCK:
        now = _time.monotonic()
        cached = _SESSION_CACHE.get(cache_key)
        if cached is not None and now - cached[0] < _SESSION_CACHE_TTL:
            return cached[1]
        records = list_sessions(home=lambda: home_path)
        expired = [key for key, (stamp, _) in _SESSION_CACHE.items() if now - stamp >= _SESSION_CACHE_TTL]
        for key in expired:
            del _SESSION_CACHE[key]
        _SESSION_CACHE[cache_key] = (now, records)
        return records


def sort_records_by_activity(records: Iterable[SessionRecord]) -> list[SessionRecord]:
    """Order records newest first, keeping unknown-activity rows at the end."""
    ordered = list(records)
    known = [record for record in ordered if parse_activity(record.last_activity) is not None]
    unknown = [record for record in ordered if parse_activity(record.last_activity) is None]
    known.sort(key=lambda record: parse_activity(record.last_activity), reverse=True)
    return known + unknown


def find_sessions_for_cwd(
    cwd: str,
    *,
    tool: str | None = None,
    home: HomeResolver = _default_home,
) -> list[SessionRecord]:
    """Find sessions that ran in ``cwd``, most-recent first.

    Handles the multi-session case: if a user ran a tool in the same directory
    multiple times, all matching sessions are returned ordered by normalized
    last activity (descending).  Uses a short-lived cache so that a single
    restore (which calls this once per item) does not re-scan 300+ files.
    """
    home_path = home()
    target = os.path.normpath(cwd)
    if tool is None:
        all_records = _list_sessions_cached(home_path)
    else:
        all_records = list_sessions(tool=tool, home=home, project=Path(target))
    matching = [
        r for r in all_records
        if r.cwd and os.path.normpath(r.cwd) == target
    ]
    return sort_records_by_activity(matching)


def find_active_session_id(tool: str) -> str | None:
    """Find the currently-running session id for ``tool`` via env vars.

    codex exposes ``CODEX_SESSION_ID`` in the process environment.  Other tools
    don't expose a live env var; for them this returns None and the caller
    falls back to ``find_sessions_for_cwd``.
    """
    env_var = {
        "codex": "CODEX_SESSION_ID",
    }.get(tool)
    if env_var is None:
        return None
    return os.environ.get(env_var)

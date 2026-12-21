# SPDX-License-Identifier: GPL-3.0-or-later
"""Dual restore backends with a graceful fallback chain.

TermRecall can discover restorable sessions from two sources, tried in order:

1. **capture** — the background server's recorded workspace (knows the exact
   open-tab set at crash time, but only for sessions begun after install and
   only while the server is running).
2. **timestamp** — the agent tools' own on-disk session stores, grouped by
   working directory and sorted by last-activity (works retroactively, needs
   nothing running, but shows *candidates* per folder rather than the exact
   open tabs).

``--backend auto`` (the default) tries capture first and falls back to
timestamp when the server is unreachable or has no workspace.  This means no
single failing component stops restore: if the daemon is down, timestamp takes
over; if a tool's store is unreadable, that folder is simply skipped.  An
explicit ``--backend capture`` or ``--backend timestamp`` pins one source.

Identity: a historical candidate keeps the full native session ID plus the
catalog source/store it came from.  ``item_id`` is that composite identity, so
two sessions sharing an ID prefix -- or the same ID in two configured stores --
stay separately selectable.  Display numbers belong to the UI, never here.
"""

from __future__ import annotations

import hashlib
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Mapping

from termrecall.adapters.resume import NATIVE_HISTORY_TOOLS
from termrecall.model import MAX_ID_CHARS
from termrecall.sessions import (
    SessionRecord,
    discovery_env,
    list_sessions,
    normalize_activity,
    parse_activity,
    sort_records_by_activity,
)

from datetime import datetime, timezone


def relative_time(ts: str) -> str:
    """Render an ISO timestamp as a human 'ago' string (e.g. '3m ago').

    Empty/unknown timestamps become 'unknown'.  Never raises.
    """
    value = parse_activity(ts)
    if value is None:
        return "unknown"
    try:
        secs = (datetime.now(timezone.utc) - value).total_seconds()
    except (ValueError, TypeError, OverflowError):
        return "unknown"
    if secs < 0:
        return "just now"
    if secs < 60:
        return f"{int(secs)}s ago"
    if secs < 3600:
        return f"{int(secs / 60)}m ago"
    if secs < 86400:
        return f"{int(secs / 3600)}h ago"
    if secs < 8 * 86400:
        return f"{int(secs / 86400)}d ago"
    # Long day counts ("1113d ago") are hard to place; show the local date.
    local = value.astimezone()
    return f"{local.day} {local:%b %Y}"


TOOL_DISPLAY_NAMES = {
    "pi": "Pi",
    "codex": "Codex",
    "opencode": "OpenCode",
    "hermes": "Hermes",
    "claude": "Claude Code",
    "omp": "Oh My Pi",
    "gemini": "Gemini CLI",
    "copilot": "GitHub Copilot CLI",
    "aider": "Aider",
}


def tool_display_name(tool: str, default: str | None = None) -> str:
    """Human-facing product name for a tool id."""
    return TOOL_DISPLAY_NAMES.get(tool, tool if default is None else default)


class Backend(StrEnum):
    AUTO = "auto"
    CAPTURE = "capture"
    TIMESTAMP = "timestamp"


@dataclass(frozen=True, slots=True)
class RestoreCandidate:
    """A single restorable session discovered by any backend.

    Mirrors the fields the restore UI needs, so both backends produce the same
    shape and the CLI never has to know which source it came from.  The new
    ``store``/``title`` fields default so existing construction sites keep
    working.
    """
    item_id: str            # composite identity (tool + store + native id)
    tool: str
    session_id: str         # the tool's FULL native session id
    cwd: str
    summary: str
    first_activity: str     # normalized UTC ISO-8601, or "" when unknown
    last_activity: str      # normalized UTC ISO-8601, or "" when unknown
    resume_command: str     # the argv the server/CLI resolved, or ""
    source: str             # "capture" | "timestamp"
    store: str = "default"  # catalog source/profile identity
    title: str = ""         # session display name where the store has one
    unavailable_reason: str = ""
    source_path: str = ""
    provider_argv: tuple[str, ...] = ()

    @property
    def activity_known(self) -> bool:
        """True when ordering/filtering can trust ``last_activity``."""
        return parse_activity(self.last_activity) is not None

    @property
    def display_name(self) -> str:
        """Short, human-facing label: title, else preview, else id prefix."""
        return self.title or self.summary or self.session_id


def candidate_item_id(tool: str, store: str, session_id: str) -> str:
    """Stable composite selection identity for one catalog row."""
    composite = ":".join(value.replace("%", "%25").replace(":", "%3A")
                         for value in (tool, store or "default", session_id))
    if len(composite) <= MAX_ID_CHARS:
        return composite
    # The key must fit restore outcomes while the candidate keeps the full identity.
    digest = hashlib.sha256(composite.encode("utf-8", errors="surrogatepass")).hexdigest()
    return f"::{digest}"


def _activity_timestamp(candidate: RestoreCandidate) -> float:
    parsed = parse_activity(candidate.last_activity)
    return parsed.timestamp() if parsed is not None else 0.0


def _identity_key(candidate: RestoreCandidate) -> tuple[str, str, str, str]:
    return (candidate.tool, candidate.store, candidate.session_id, candidate.item_id)


def order_candidates(
    candidates: "list[RestoreCandidate] | tuple[RestoreCandidate, ...]",
    *,
    newest_first: bool = True,
) -> list[RestoreCandidate]:
    """Order by verified activity, keeping unknown-activity rows visible.

    Rows with no trustworthy timestamp are placed after dated rows (never
    interleaved by a fake epoch), so a broken store cannot jump the queue.
    """
    dated = [candidate for candidate in candidates if candidate.activity_known]
    undated = [candidate for candidate in candidates if not candidate.activity_known]
    dated.sort(key=_activity_timestamp, reverse=newest_first)
    # Stable, deterministic tie-break for rows sharing (or lacking) a timestamp.
    dated.sort(key=_identity_key)
    dated.sort(key=_activity_timestamp, reverse=newest_first)
    undated.sort(key=_identity_key)
    return dated + undated


def _resume_command_for(
    tool: str,
    session_id: str | None,
    store: str = "default",
    *,
    source_path: str = "",
    cwd: str = "",
    home: Path | None = None,
) -> str:
    """Build the resume argv for a tool+session (best-effort; empty on failure).

    Pi file paths pin the selection across its cwd-scoped and configured
    stores. Other tools take the exact native ID.
    """
    if tool not in NATIVE_HISTORY_TOOLS or not session_id:
        return ""
    if tool == "aider":
        from termrecall.aider_history import resolve_aider_history

        argv = resolve_aider_history(session_id, Path(cwd), Path(source_path))
        return shlex.join(argv) if argv and shutil.which("aider") else ""
    if tool == "copilot":
        from termrecall.copilot_history import validate_copilot_session

        source = Path(store) / "session-state" / session_id / "events.jsonl"
        if (str(source) == source_path and shutil.which("env") and shutil.which("copilot")
                and validate_copilot_session(session_id, cwd, store)):
            return shlex.join(("env", f"COPILOT_HOME={store}", "copilot", "--session-id", session_id))
        return ""
    if tool == "gemini":
        from termrecall.gemini_history import resolve_gemini_history

        profile_home = home or Path.home()
        env = discovery_env(profile_home)
        record = SessionRecord(tool, session_id, cwd, source_path=source_path, store=store)
        if resolve_gemini_history(record, profile_home, env) is not None:
            return _gemini_command(record, profile_home, env)
        return ""
    if tool == "omp":
        from termrecall.model import OmpBinding
        from termrecall.omp_capture import resolve_bound_omp

        try:
            binding = OmpBinding(session_id, source_path)
        except ValueError:
            return ""
        argv = resolve_bound_omp(binding, home if home is not None else Path.home(), Path(cwd))
        return shlex.join(argv) if argv and argv[2] == store and shutil.which("omp") else ""
    try:
        from termrecall.adapters.resume import build_resume_argv, find_resume_adapter
        match = find_resume_adapter(tool)
        if match is None:
            return ""
        if tool == "pi" and Path(source_path).is_absolute():
            return shlex.join((
                match.executable, "--session-dir", str(Path(source_path).parent),
                "--session", source_path,
            ))
        argv = list(build_resume_argv(match, session_id))
        if tool == "codex" and Path(store).is_absolute():
            argv[:0] = ["env", f"CODEX_HOME={store}"]
        if tool == "pi" and store.startswith("/"):
            argv[1:1] = ["--session-dir", store]
        database = Path(source_path)
        if database.is_absolute():
            if tool == "opencode":
                argv[:0] = ["env", f"XDG_DATA_HOME={database.parent.parent}"]
            elif tool == "hermes":
                directory = database.parent
                profile = directory.name if directory.parent.name == "profiles" else "default"
                root = directory.parent.parent if profile != "default" else directory
                argv[1:1] = ["--profile", profile]
                argv[:0] = ["env", f"HERMES_HOME={root}"]
        return shlex.join(argv)
    except (OSError, ValueError, LookupError, subprocess.SubprocessError):
        return ""


def _resume_unavailable_reason(tool: str) -> str:
    """Say why no resume command was built for a native-history tool."""
    from termrecall.adapters.resume import _KNOWN_NATIVE_RESUME, _probe_help_output

    if shutil.which(tool) is None:
        return f"Native resume is unavailable: {tool} was not found on PATH."
    known = _KNOWN_NATIVE_RESUME.get(tool)
    if known is None:
        return f"Native resume is unavailable for this {tool} conversation."
    if not _probe_help_output(tool, shutil.which):
        return f"Native resume is unavailable: {tool} --help failed or printed nothing."
    options = " or ".join(known[1])
    return f"Native resume is unavailable: {tool} --help does not list {options}."


def _gemini_command(record: SessionRecord, home: Path, env: Mapping[str, str] | None) -> str:
    if not shutil.which("env") or not shutil.which("gemini"):
        return ""
    values = discovery_env(home, env)
    return shlex.join((
        "env", f"GEMINI_CLI_HOME={values.get('GEMINI_CLI_HOME') or home}",
        f"SANDBOX={values.get('SANDBOX', '')}", "gemini", "--resume", record.session_id,
    ))


def _candidate_from_record(
    record: SessionRecord, *, source: str, item_id: str | None = None, home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> RestoreCandidate:
    reason = record.unavailable_reason
    command = ""
    if record.provider_argv:
        if not reason and shutil.which(record.provider_argv[0]) is not None:
            command = shlex.join(record.provider_argv)
        else:
            reason = reason or "The configured provider executable is unavailable."
    elif record.tool not in NATIVE_HISTORY_TOOLS:
        reason = reason or "This history format has no supported native resume command."
    elif not reason:
        if record.tool == "gemini":
            # The reader already verifies the project mapping. Recheck the selected
            # file at launch without scanning it again for each displayed row.
            command = _gemini_command(record, home or Path.home(), env)
        else:
            command = _resume_command_for(
                record.tool, record.session_id, record.store,
                source_path=record.source_path, cwd=record.cwd, home=home,
            )
        if not command:
            reason = _resume_unavailable_reason(record.tool)
    return RestoreCandidate(
        item_id=item_id or candidate_item_id(record.tool, record.store, record.session_id),
        tool=record.tool,
        session_id=record.session_id,
        cwd=record.cwd,
        summary=record.summary,
        first_activity=normalize_activity(record.first_activity),
        last_activity=normalize_activity(record.last_activity),
        resume_command=command,
        source=source,
        store=record.store or "default",
        title=record.title,
        unavailable_reason=reason,
        source_path=record.source_path,
        provider_argv=record.provider_argv,
    )


def candidates_from_timestamp(
    home: Path,
    env: Mapping[str, str] | None = None,
    *, project: Path | None = None,
) -> list[RestoreCandidate]:
    """Discover restorable sessions from the tools' own stores, no background.

    Surfaces every session grouped by (tool, store, cwd) so multiple tabs from
    the same directory are all selectable, ordered by verified last activity.
    ``env`` selects the environment used for configured-store discovery; the
    default (``None``) means the real user's home, so production callers keep
    working unchanged.
    """
    try:
        sessions = list_sessions(home=lambda: home, env=env, project=project)
    except (OSError, ValueError):
        return []
    by_group: dict[tuple[str, str, str], list[SessionRecord]] = {}
    for rec in sessions:
        if not rec.cwd:
            continue
        by_group.setdefault((rec.tool, rec.store, rec.cwd), []).append(rec)
    candidates: list[RestoreCandidate] = []
    for group in by_group.values():
        for rec in sort_records_by_activity(group):
            candidates.append(_candidate_from_record(rec, source="timestamp", home=home, env=env))
    return order_candidates(candidates)


def candidates_from_capture(workspace_items, *, home: Path | None = None) -> list[RestoreCandidate]:
    """Convert a capture-backend RecoveryWorkspace into candidates.

    Each candidate preserves its capture item ID. Resume requires an exact
    binding whose file can still be verified in that tool's store.
    """
    candidates: list[RestoreCandidate] = []
    if workspace_items is None:
        return candidates
    for item in workspace_items:
        try:
            command = item.shell.command
            tool = ""
            if command is not None:
                from termrecall.classifier import _parse_one_simple_command
                command_text = command.executable or command.display
                tool = _parse_one_simple_command(command_text).executable
            binding = getattr(item.shell, f"{tool}_binding", None) if tool in {"pi", "codex", "omp"} else None
            native_argv = ()
            if binding is not None:
                from termrecall.adapters.resume import find_resume_adapter
                from termrecall.recovery import bound_agent_argv
                available = shutil.which(tool) is not None if tool == "omp" else find_resume_adapter(tool) is not None
                if available:
                    native_argv = bound_agent_argv(item.shell, tool, home or Path.home())
            candidates.append(RestoreCandidate(
                item_id=item.item_id,
                tool=tool,
                session_id=binding.session_id if native_argv else "",
                cwd=str(item.directory),
                summary="",
                first_activity="",
                last_activity="",
                resume_command=shlex.join(native_argv) if native_argv else "",
                source="capture",
                store="capture",
            ))
        except (AttributeError, OSError, ValueError):
            continue
    return candidates


def resolve_candidates(
    backend: Backend,
    home: Path,
    capture_workspace_items=None,
) -> tuple[list[RestoreCandidate], str]:
    """Run the fallback chain and return (candidates, source_used).

    Never raises: if the preferred source fails or is empty, it falls through
    to the next so one broken component never stops restore.  Returns the
    source name actually used ("capture" / "timestamp") for diagnostics.
    """
    if backend is Backend.TIMESTAMP:
        return candidates_from_timestamp(home), "timestamp"
    if backend is Backend.CAPTURE:
        if capture_workspace_items is not None:
            captured = candidates_from_capture(capture_workspace_items, home=home)
            if captured:
                return captured, "capture"
        return [], "capture"
    # auto: capture first, timestamp on failure/empty.
    if capture_workspace_items is not None:
        captured = candidates_from_capture(capture_workspace_items, home=home)
        if captured:
            return captured, "capture"
    return candidates_from_timestamp(home), "timestamp"

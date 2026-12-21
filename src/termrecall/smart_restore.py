# SPDX-License-Identifier: GPL-3.0-or-later
"""Interactive, no-flags session restoration."""

from __future__ import annotations

import os
import shlex
import shutil
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from termrecall.adapters.base import LaunchItem
from termrecall.adapters.registry import create_history_adapter, detect_history_adapter
from termrecall.backends import RestoreCandidate, _resume_command_for, candidates_from_timestamp, relative_time
from termrecall.model import OmpBinding, Outcome, OutcomeKind
from termrecall.omp_capture import resolve_bound_omp
from termrecall.pi_capture import pi_file_matches
from termrecall.sessions import clean_preview, configured_history
from termrecall.smart_query import apply_query, paginate, parse_query


PAGE_SIZE = 15


def terminal_text(text: str) -> str:
    """Display an exact value on one line, escaping terminal controls."""
    return "".join(character if character.isprintable() else ascii(character)[1:-1] for character in text)


def terminal_heading(text: str, stdout: TextIO) -> str:
    if stdout.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM", "dumb") != "dumb":
        return f"\x1b[1;36m{text}\x1b[0m"
    return text


def _page_size(stdout: TextIO) -> int:
    try:
        lines = os.get_terminal_size(stdout.fileno()).lines
    except (OSError, ValueError):
        return PAGE_SIZE
    return max(4, min(PAGE_SIZE, (lines - 9) // 3))


def _render_page(
    rows: Sequence[RestoreCandidate], page: int, size: int, query: str, stdout: TextIO, *, label: str,
) -> None:
    visible, total = paginate(rows, page=page, page_size=size)
    print(file=stdout)
    if query:
        print(f"  Filter · {clean_preview(query)}", file=stdout)
    if not visible:
        print("  No matches. Enter another search or type reset.", file=stdout)
        return
    pages = (total + size - 1) // size
    start = (page - 1) * size + 1
    end = min(page * size, total)
    print(f"  {terminal_heading(f'{label} {start}–{end} of {total}', stdout)}  ·  Page {page}/{pages}", file=stdout)
    for offset, candidate in enumerate(visible, 1):
        number = start + offset - 1
        tool = {"pi": "Pi", "omp": "Oh My Pi", "codex": "Codex", "opencode": "OpenCode", "hermes": "Hermes"}.get(
            candidate.tool, clean_preview(candidate.tool) or "Shell",
        )
        if candidate.store != "default":
            tool += f" ({terminal_text(candidate.store)})"
        age = relative_time(candidate.last_activity)
        availability = "  ·  Directory only" if candidate.unavailable_reason else ""
        print(f"  {number:>3}  {tool}  ·  {age}{availability}", file=stdout)
        if preview := clean_preview(candidate.title or candidate.summary):
            print(f"       {preview}", file=stdout)
        print(f"       {terminal_text(candidate.cwd)}", file=stdout)


def selection_numbers(value: str, maximum: int) -> list[int] | None:
    tokens = value.replace(",", " ").split()
    if not tokens or not all(token.isascii() and token.isdecimal() and len(token) < 10 for token in tokens):
        return None
    numbers = [int(token) for token in tokens]
    if len(numbers) != len(set(numbers)) or any(number < 1 or number > maximum for number in numbers):
        return None
    return numbers


def _show_help(stdout: TextIO, known_tools: set[str] | None = None) -> None:
    tools = " ".join(sorted(known_tools or {"<tool>"}))
    print("\n  Commands:", file=stdout)
    print(f"    {tools:22s} filter by any discovered tool", file=stdout)
    print("    pi yesterday api_scraping", file=stdout)
    print("                          combine a tool, date, path, or conversation text", file=stdout)
    print("    today / yesterday     filter by date", file=stdout)
    print("    after YYYY-MM-DD      filter from a date", file=stdout)
    print("    before YYYY-MM-DD     filter before a date", file=stdout)
    print("    sort newest|oldest|tool|directory", file=stdout)
    print("    n / p                 next / previous page", file=stdout)
    print("    reset                 clear filters", file=stdout)
    print("    select all            select all current matches", file=stdout)
    print("    numbers               select exact sessions, e.g. 1,2,5", file=stdout)
    print("    q                     cancel", file=stdout)


def select_candidates(
    candidates: Sequence[RestoreCandidate], stdin: TextIO, stdout: TextIO, stderr: TextIO,
) -> list[RestoreCandidate] | None:
    """Select an ordered batch by the numbers shown for the current filter."""
    known_tools = {clean_preview(candidate.tool).casefold() for candidate in candidates if candidate.tool}
    filtered = list(candidates)
    page, query_text = 1, ""
    size = _page_size(stdout)
    is_capture = bool(candidates and candidates[0].source == "capture")
    heading, label = ("Captured workspace", "Tabs") if is_capture else ("Saved conversations", "Sessions")
    item = "tab" if is_capture else "session"
    print(f"\n  {terminal_heading(heading, stdout)}", file=stdout)
    print(f"  Enter {item} numbers such as 1,2,5, or search by tool, folder, date, or text.", file=stdout)
    print("  n Next page  ·  p Previous page  ·  reset Clear search  ·  help  ·  q Cancel", file=stdout)
    while True:
        _render_page(filtered, page, size, query_text, stdout, label=label)
        print("\n  Search or select > ", end="", file=stdout, flush=True)
        answer = stdin.readline()
        if not answer or not answer.strip():
            print("Cancelled.", file=stderr)
            return None
        raw = answer.strip()
        command = raw.casefold()
        if command in {"q", "quit", "cancel"}:
            print("Cancelled.", file=stderr)
            return None
        if command in {"n", "next"}:
            if page * size < len(filtered):
                page += 1
            else:
                print("Already on the last page.", file=stderr)
            continue
        if command in {"p", "prev", "previous"}:
            page = max(1, page - 1)
            continue
        if command in {"reset", "clear"}:
            filtered, page, query_text = list(candidates), 1, ""
            continue
        if command in {"help", "?"}:
            _show_help(stdout, known_tools)
            continue
        if command == "select all":
            if not filtered:
                print("No sessions match the current filter.", file=stderr)
                continue
            if len(filtered) > 50:
                print(f"  Select all {len(filtered)} matches? Type 'confirm all' to continue. ",
                      end="", file=stdout, flush=True)
                confirmation = stdin.readline().strip().casefold()
                if confirmation != "confirm all":
                    continue
            return list(filtered)
        if command == "all":
            print("Type 'select all' to select the current matches.", file=stderr)
            continue
        if command == "sort" or command.startswith("sort "):
            if command == "sort":
                print("Sort by newest, oldest, tool, or directory.", file=stderr)
                continue
            sort_name = command.split(None, 1)[1]
            if sort_name not in {"newest", "oldest", "tool", "directory", "activity"}:
                print("Sort by newest, oldest, tool, or directory.", file=stderr)
                continue
            filtered = apply_query(filtered, parse_query(f"sort {sort_name}", known_tools=known_tools))
            page = 1
            continue
        value = command.removeprefix("select ").strip()
        tokens = value.replace(",", " ").split()
        if command.startswith("select ") or (tokens and all(token.isdecimal() for token in tokens)):
            numbers = selection_numbers(value, len(filtered))
            if numbers is not None:
                return [filtered[number - 1] for number in numbers]
            if filtered:
                print(f"Selection must use distinct numbers from 1 to {len(filtered)}.", file=stderr)
            else:
                print("Search or reset to find sessions before selecting.", file=stderr)
            continue
        query = parse_query(raw, known_tools=known_tools)
        filtered = apply_query(candidates, query)
        page, query_text = 1, raw


def approve_batch(rows: Sequence[tuple[str, str]], stdin: TextIO, stdout: TextIO) -> bool:
    noun = "tab" if len(rows) == 1 else "tabs"
    print(f"\n{terminal_heading(f'Open {len(rows)} {noun}?', stdout)}", file=stdout)
    for index, (action, directory) in enumerate(rows, 1):
        print(f"  {index}. {terminal_text(action)}", file=stdout)
        print(f"     {terminal_text(directory)}", file=stdout)
    print("Type y to open, or press Enter to cancel [y/N] ", end="", file=stdout, flush=True)
    return stdin.readline().strip().casefold() in {"y", "yes"}


@dataclass(frozen=True, slots=True)
class HistoryItem:
    candidate: RestoreCandidate
    directory: Path
    command: str | None
    reason: str = ""

    @property
    def action(self) -> str:
        identity = f"{self.candidate.tool} {self.candidate.session_id}"
        if self.candidate.store != "default":
            identity += f" ({self.candidate.store})"
        if self.command:
            if self.candidate.provider_argv:
                return f"Resume {identity} using {self.command}"
            return f"Resume {identity}"
        suffix = f" ({self.reason})" if self.reason else ""
        return f"Open directory only for {identity}{suffix}"


class HistoryLaunchError(RuntimeError):
    """A reviewed history batch could not start a terminal adapter."""


def _available_history_directory(directory: Path) -> bool:
    return directory.is_absolute() and directory.is_dir()


def prepare_history(
    candidates: Sequence[RestoreCandidate], *, directory_only: bool = False,
) -> tuple[HistoryItem, ...]:
    """Resolve available saved-history selections for review without launching them."""
    items = []
    for candidate in candidates:
        directory = Path(candidate.cwd)
        if _available_history_directory(directory):
            command = None if directory_only else candidate.resume_command or None
            reason = "" if directory_only else candidate.unavailable_reason
            items.append(HistoryItem(candidate, directory, command, reason))
    return tuple(items)


def launch_history(
    items: Sequence[HistoryItem], *, on_launch: Callable[[int], None] | None = None,
    terminal: str | None = None,
) -> tuple[Outcome, ...]:
    """Launch the reviewed batch and return one outcome per item in selection order."""
    if not items:
        return ()
    has_provider_launch = any(item.command and item.candidate.provider_argv for item in items)
    adapter_name = terminal or detect_history_adapter(native_only=has_provider_launch)
    if adapter_name is None:
        raise HistoryLaunchError("No supported terminal detected.")
    try:
        adapter = create_history_adapter(adapter_name)
    except ValueError as exc:
        raise HistoryLaunchError(f"Unable to create terminal adapter: {exc}") from exc
    if terminal and not adapter.detect():
        raise HistoryLaunchError(f"Requested terminal is unavailable: {terminal}")

    launch_items = []
    outcomes: dict[str, Outcome] = {}
    providers = {}
    if has_provider_launch:
        current, _ = configured_history(Path.home())
        providers = {(row.tool, row.store, row.session_id): row for row in current}
    for item in items:
        candidate, directory, command = item.candidate, item.directory, item.command
        identifier = candidate.item_id
        if not _available_history_directory(directory):
            outcomes[identifier] = Outcome(identifier, OutcomeKind.SKIP, "Directory unavailable. Skipping.")
        elif command and candidate.provider_argv:
            current = providers.get((candidate.tool, candidate.store, candidate.session_id))
            if (current is None or current.cwd != str(directory) or current.source_path != candidate.source_path
                    or current.provider_argv != candidate.provider_argv
                    or shutil.which(candidate.provider_argv[0]) is None):
                outcomes[identifier] = Outcome(identifier, OutcomeKind.SKIP, "Configured provider selection changed or is unavailable.")
            elif not getattr(adapter, "supports_native_argv", False):
                outcomes[identifier] = Outcome(identifier, OutcomeKind.SKIP, "This terminal cannot run configured provider arguments directly.")
            else:
                launch_items.append(LaunchItem(identifier, directory, None, native_argv=candidate.provider_argv))
        elif command and candidate.tool == "pi" and not pi_file_matches(
            Path(candidate.source_path), candidate.session_id, directory,
        ):
            outcomes[identifier] = Outcome(
                identifier, OutcomeKind.SKIP, "Selected Pi conversation changed or is unavailable. Skipping.",
            )
        elif command and candidate.tool == "omp" and not _omp_selection_matches(candidate, directory, command):
            outcomes[identifier] = Outcome(identifier, OutcomeKind.SKIP, "Selected Oh My Pi conversation changed or is unavailable. Skipping.")
        elif (command and candidate.tool in {"aider", "copilot", "gemini"}
              and not _history_selection_matches(candidate, directory, command)):
            outcomes[identifier] = Outcome(identifier, OutcomeKind.SKIP, "Selected history changed or is unavailable. Skipping.")
        elif command and getattr(adapter, "supports_native_argv", False):
            launch_items.append(LaunchItem(identifier, directory, None, native_argv=tuple(shlex.split(command))))
        else:
            launch_items.append(LaunchItem(identifier, directory, command))
    if launch_items:
        actions = adapter.plan(tuple(launch_items))
        if on_launch is not None:
            on_launch(len(launch_items))
        for outcome in adapter.execute(actions, attempt_id="smart-restore"):
            outcomes[outcome.item_id] = outcome
    return tuple(
        outcomes.get(identifier) or Outcome(identifier, OutcomeKind.UNCERTAIN, "Terminal launch unconfirmed.")
        for identifier in (item.candidate.item_id for item in items)
    )


def _history_selection_matches(candidate: RestoreCandidate, directory: Path, command: str) -> bool:
    return _resume_command_for(
        candidate.tool, candidate.session_id, candidate.store,
        source_path=candidate.source_path, cwd=str(directory), home=Path.home(),
    ) == command


def _omp_selection_matches(candidate: RestoreCandidate, directory: Path, command: str) -> bool:
    try:
        binding = OmpBinding(candidate.session_id, candidate.source_path)
    except ValueError:
        return False
    argv = resolve_bound_omp(binding, Path.home(), directory)
    return bool(argv) and shlex.join(argv) == command and shutil.which("omp") is not None


def run_smart_restore(
    stdin: TextIO, stdout: TextIO, stderr: TextIO, *,
    select_all: bool = False, directory_only: bool = False, terminal: str | None = None,
) -> int:
    """Browse and restore saved agent conversations without a service."""
    if not select_all and not stdin.isatty():
        print("Restore requires an interactive terminal.", file=stderr)
        return 2
    candidates = candidates_from_timestamp(Path.home())
    if not candidates:
        print("No sessions found.", file=stdout)
        return 1
    selected = candidates if select_all else select_candidates(candidates, stdin, stdout, stderr)
    if not selected:
        return 2

    pending = []
    for candidate in selected:
        prepared = prepare_history((candidate,), directory_only=directory_only)
        if prepared:
            pending.extend(prepared)
            continue
        print(f"Directory unavailable: {clean_preview(candidate.cwd)}", file=stderr)
        if select_all:
            continue
        print("Enter a replacement absolute directory for a shell, or press Enter to skip: ",
              end="", file=stdout, flush=True)
        replacement = stdin.readline()
        if not replacement.strip():
            continue
        directory = Path(replacement.rstrip("\r\n")).expanduser()
        if not _available_history_directory(directory):
            print("Replacement directory is unavailable; skipping this item.", file=stderr)
            continue
        reason = "" if directory_only else candidate.unavailable_reason
        pending.append(HistoryItem(candidate, directory, None, reason))
    if not pending:
        print("No selected directories are available.", file=stderr)
        return 1

    preview = [(item.action, str(item.directory)) for item in pending]
    if not select_all and not approve_batch(preview, stdin, stdout):
        print("Restore cancelled.", file=stderr)
        return 2

    def show_launch(count: int) -> None:
        noun = "selection" if count == 1 else "selections"
        print(f"\n  Opening {count} {noun}…", file=stdout, flush=True)

    try:
        outcomes = launch_history(pending, on_launch=show_launch, terminal=terminal)
    except HistoryLaunchError as exc:
        print(str(exc), file=stderr)
        return 3

    failed = len(pending) != len(selected)
    labels = {candidate.item_id: f"{candidate.tool} {candidate.session_id}" for candidate in selected}
    for outcome in outcomes:
        outcome_failed = outcome.kind.value != "success"
        failed = failed or outcome_failed
        label = labels.get(outcome.item_id, outcome.item_id)
        output = stderr if outcome.kind is OutcomeKind.SKIP else stdout
        print(f"  {terminal_text(label)}  ·  {terminal_text(outcome.message)}", file=output)
    print("\n  Restore finished with warnings or failures." if failed else "\n  Restore finished.", file=stdout)
    return 1 if failed else 0

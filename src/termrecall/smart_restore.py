# SPDX-License-Identifier: GPL-3.0-or-later
"""Interactive, no-flags session restoration."""

from __future__ import annotations

import os
import shlex
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from termrecall.adapters.base import LaunchItem
from termrecall.adapters.registry import create_adapter, detect_adapter
from termrecall.backends import RestoreCandidate, candidates_from_timestamp, relative_time
from termrecall.pi_capture import pi_file_matches
from termrecall.sessions import clean_preview
from termrecall.smart_query import apply_query, paginate, parse_query


PAGE_SIZE = 15


def terminal_text(text: str) -> str:
    """Display an exact value on one line, escaping terminal controls."""
    return "".join(character if character.isprintable() else ascii(character)[1:-1] for character in text)


def _heading(text: str, stdout: TextIO) -> str:
    if stdout.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM", "dumb") != "dumb":
        return f"\x1b[1;36m{text}\x1b[0m"
    return text


def _page_size(stdout: TextIO) -> int:
    try:
        lines = os.get_terminal_size(stdout.fileno()).lines
    except (OSError, ValueError):
        return PAGE_SIZE
    return max(4, min(PAGE_SIZE, (lines - 7) // 3))


def _render_page(
    rows: Sequence[RestoreCandidate], page: int, size: int, query: str, stdout: TextIO,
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
    print(f"  {_heading(f'Sessions {start}–{end} of {total}', stdout)}  ·  Page {page}/{pages}", file=stdout)
    for offset, candidate in enumerate(visible, 1):
        number = start + offset - 1
        tool = {"pi": "Pi", "codex": "Codex", "opencode": "OpenCode", "hermes": "Hermes"}.get(
            candidate.tool, clean_preview(candidate.tool) or "Shell",
        )
        age = relative_time(candidate.last_activity)
        availability = "  ·  Directory only" if candidate.unavailable_reason else ""
        print(f"  {number:>3}  {tool}  ·  {age}{availability}", file=stdout)
        print(f"       {terminal_text(candidate.cwd)}", file=stdout)
        if preview := clean_preview(candidate.title or candidate.summary):
            print(f"       {preview}", file=stdout)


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
    heading = "Captured workspace" if candidates and candidates[0].source == "capture" else "Saved conversations"
    print(f"\n  {_heading(heading, stdout)}", file=stdout)
    print("  Search by tool, folder, date, or text. Select by number (1,2,5).", file=stdout)
    print("  n next  ·  p back  ·  reset  ·  help  ·  q cancel", file=stdout)
    while True:
        _render_page(filtered, page, size, query_text, stdout)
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
    print(f"\n{_heading(f'Open {len(rows)} {noun}?', stdout)}", file=stdout)
    for index, (action, directory) in enumerate(rows, 1):
        print(f"  {index}. {terminal_text(action)}", file=stdout)
        print(f"     {terminal_text(directory)}", file=stdout)
    print("Proceed? [y/N] ", end="", file=stdout, flush=True)
    return stdin.readline().strip().casefold() in {"y", "yes"}


def run_smart_restore(
    stdin: TextIO, stdout: TextIO, stderr: TextIO, *,
    select_all: bool = False, directory_only: bool = False,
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

    pending: list[tuple[RestoreCandidate, Path, str | None]] = []
    for candidate in selected:
        directory = Path(candidate.cwd)
        command = None if directory_only else candidate.resume_command or None
        if not directory.is_absolute() or not directory.is_dir():
            print(f"Directory unavailable: {clean_preview(candidate.cwd)}", file=stderr)
            if select_all:
                continue
            print("Enter a replacement absolute directory for a shell, or press Enter to skip: ",
                  end="", file=stdout, flush=True)
            replacement = stdin.readline()
            if not replacement.strip():
                continue
            directory = Path(replacement.rstrip("\r\n")).expanduser()
            if not directory.is_absolute() or not directory.is_dir():
                print("Replacement directory is unavailable; skipping this item.", file=stderr)
                continue
            command = None
        pending.append((candidate, directory, command))
    if not pending:
        print("No selected directories are available.", file=stderr)
        return 1

    preview = []
    for candidate, directory, command in pending:
        identity = f"{candidate.tool} {candidate.session_id}"
        action = f"Resume {identity}" if command else f"Open directory only for {identity}"
        if not command and not directory_only and candidate.unavailable_reason:
            action = f"{action} ({candidate.unavailable_reason})"
        preview.append((action, str(directory)))
    if not select_all and not approve_batch(preview, stdin, stdout):
        print("Restore cancelled.", file=stderr)
        return 2

    adapter_name = detect_adapter()
    if adapter_name is None:
        print("No supported terminal detected.", file=stderr)
        return 3
    try:
        adapter = create_adapter(adapter_name)
    except ValueError as exc:
        print(f"Unable to create terminal adapter: {exc}", file=stderr)
        return 3

    launch_items = []
    for candidate, directory, command in pending:
        if command and candidate.tool == "pi" and not pi_file_matches(
            Path(candidate.source_path), candidate.session_id, directory,
        ):
            print(f"Selected Pi conversation {clean_preview(candidate.session_id)} changed or is unavailable. Skipping.",
                  file=stderr)
            continue
        if command and adapter_name == "gnome-terminal":
            launch_items.append(LaunchItem(candidate.item_id, directory, None, native_argv=tuple(shlex.split(command))))
        else:
            launch_items.append(LaunchItem(candidate.item_id, directory, command))
    if not launch_items:
        return 1
    actions = adapter.plan(tuple(launch_items))
    noun = "tab" if len(launch_items) == 1 else "tabs"
    print(f"\n  Opening {len(launch_items)} {noun}…", file=stdout, flush=True)
    outcomes = adapter.execute(actions, attempt_id="smart-restore")
    failed = len(launch_items) != len(selected)
    labels = {candidate.item_id: f"{candidate.tool} {candidate.session_id}" for candidate in selected}
    for outcome in outcomes:
        outcome_failed = outcome.kind.value != "success"
        failed = failed or outcome_failed
        label = labels.get(outcome.item_id, outcome.item_id)
        print(f"  {terminal_text(label)}  ·  {terminal_text(outcome.message)}", file=stdout)
    print("\n  Restore finished with warnings or failures." if failed else "\n  Restore finished.", file=stdout)
    return 1 if failed else 0

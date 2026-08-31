# SPDX-License-Identifier: GPL-3.0-or-later
"""Interactive, no-flags session restoration."""

from __future__ import annotations

from pathlib import Path
from typing import TextIO

from termrecall.adapters.base import LaunchItem
from termrecall.adapters.registry import create_adapter, detect_adapter
from termrecall.backends import candidates_from_timestamp, relative_time
from termrecall.smart_query import apply_query, paginate, parse_query


PAGE_SIZE = 15


def _render_page(rows, page: int, stdout: TextIO) -> None:
    visible, total = paginate(rows, page=page, page_size=PAGE_SIZE)
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    start = (page - 1) * PAGE_SIZE + 1 if total else 0
    end = min(page * PAGE_SIZE, total)
    print(f"\n  Sessions {start}-{end} of {total} | page {page}/{pages}", file=stdout)
    for offset, candidate in enumerate(visible, 1):
        number = (page - 1) * PAGE_SIZE + offset
        folder = Path(candidate.cwd).name if candidate.cwd else "?"
        print(f"  {number:>3}. {relative_time(candidate.last_activity):8s} {candidate.tool:12s} {folder}", file=stdout)
        print(f"       {candidate.cwd}", file=stdout)
        if candidate.summary:
            print(f"       {candidate.summary[:90]}", file=stdout)


def _numbers(value: str, maximum: int) -> list[int] | None:
    tokens = value.replace(",", " ").split()
    if not tokens or not all(token.isdigit() for token in tokens):
        return None
    numbers = [int(token) for token in tokens]
    if len(numbers) != len(set(numbers)) or any(number < 1 or number > maximum for number in numbers):
        return None
    return numbers


def _show_help(stdout: TextIO, known_tools: set[str] | None = None) -> None:
    tools = " ".join(sorted(known_tools or {"<tool>"}))
    print("\n  Commands:", file=stdout)
    print(f"    {tools:22s} filter by any discovered tool", file=stdout)
    print("    api_scraping          filter by folder or subfolder", file=stdout)
    print("    today / yesterday     filter by date", file=stdout)
    print("    after YYYY-MM-DD      filter from a date", file=stdout)
    print("    before YYYY-MM-DD     filter before a date", file=stdout)
    print("    sort newest|oldest|tool|directory", file=stdout)
    print("    n / p                 next / previous page", file=stdout)
    print("    reset                 clear filters", file=stdout)
    print("    select all            select all current matches", file=stdout)
    print("    numbers               select exact sessions, e.g. 1,2,5", file=stdout)
    print("    q                     cancel", file=stdout)


def run_smart_restore(stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    """Restore sessions through a forgiving interactive terminal workflow."""
    candidates = candidates_from_timestamp(Path.home())
    if not candidates:
        print("No sessions found.", file=stdout)
        print("Run an agent once so its session store can be discovered.", file=stdout)
        return 1

    known_tools = {candidate.tool for candidate in candidates}
    filtered = list(candidates)
    page = 1
    _show_help(stdout, known_tools)
    selected = None
    while selected is None:
        _render_page(filtered, page, stdout)
        print("\n  filter/select > ", end="", file=stdout)
        answer = stdin.readline()
        if not answer or not answer.strip():
            print("Cancelled.", file=stderr)
            return 2
        raw = answer.strip()
        command = raw.casefold()
        if command in {"q", "quit", "cancel"}:
            print("Cancelled.", file=stderr)
            return 2
        if command in {"n", "next"}:
            if page * PAGE_SIZE < len(filtered):
                page += 1
            else:
                print("Already on the last page.", file=stderr)
            continue
        if command in {"p", "prev", "previous"}:
            page = max(1, page - 1)
            continue
        if command in {"reset", "clear"}:
            filtered, page = list(candidates), 1
            continue
        if command in {"help", "?"}:
            _show_help(stdout, known_tools)
            continue
        if command == "select all":
            if len(filtered) > 50:
                print(f"  This would select {len(filtered)} historical sessions.", file=stdout)
                print("  Type 'confirm all' to continue, or anything else to keep selecting manually.", file=stdout)
                confirmation = stdin.readline().strip().casefold()
                if confirmation != "confirm all":
                    continue
            selected = list(filtered)
            continue
        if command == "all":
            print("Use 'select all' explicitly; historical sessions are not selected silently.", file=stderr)
            continue
        if command.startswith("sort "):
            sort_name = command.split(None, 1)[1]
            if sort_name not in {"newest", "oldest", "tool", "directory", "activity"}:
                print("Sort by newest, oldest, tool, or directory.", file=stderr)
                continue
            filtered = apply_query(filtered, parse_query(f"sort {sort_name}", known_tools=known_tools))
            page = 1
            continue
        numbers = _numbers(raw.removeprefix("select ").strip(), len(filtered))
        if numbers is not None:
            selected = [filtered[number - 1] for number in numbers]
            continue
        query = parse_query(raw, known_tools=known_tools)
        filtered = apply_query(candidates, query)
        page = 1
        if not filtered:
            print(f"No sessions matched '{raw}'.", file=stderr)

    print(f"\n  Restoring {len(selected)} session(s):", file=stdout)
    for candidate in selected:
        print(f"    {candidate.tool:12s} {Path(candidate.cwd).name:24s} ({relative_time(candidate.last_activity)})", file=stdout)
    print("\n  Proceed? [Y/n] ", end="", file=stdout)
    confirmation = stdin.readline()
    if confirmation and confirmation.strip().casefold() in {"n", "no"}:
        print("Cancelled.", file=stderr)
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

    launch_items = [
        LaunchItem(candidate.item_id, Path(candidate.cwd), candidate.resume_command or None)
        for candidate in selected
        if Path(candidate.cwd).is_dir()
    ]
    if not launch_items:
        print("No selected directories still exist.", file=stderr)
        return 1
    actions = adapter.plan(tuple(launch_items))
    print(f"\n  Opening {len(launch_items)} tab(s)...", file=stdout)
    outcomes = adapter.execute(actions, attempt_id="smart-restore")
    failed = False
    for outcome in outcomes:
        outcome_failed = outcome.kind.value in {"failure", "warning"}
        failed = failed or outcome_failed
        print(f"    {'✗' if outcome_failed else '✓'} {outcome.item_id}: {outcome.message}", file=stdout)
    print("\n  Done with some failures." if failed else "\n  Done.", file=stdout)
    return 1 if failed else 0

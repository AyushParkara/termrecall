# SPDX-License-Identifier: GPL-3.0-or-later
"""Smart, user-friendly restore that needs zero flags.

The user just runs `termrecall restore`. This module:
1. Reads session stores (no server needed).
2. Shows the most recent sessions in a clean list.
3. Accepts plain-language input: "pi", "api_scraping", "1,2,3", "1 2 3".
4. Launches terminal tabs for the matched sessions.

No flags to remember, no --backend, no --tool, no --cwd. Just run it.
"""

from __future__ import annotations

import os
import shlex
from pathlib import Path
from typing import TextIO

from termrecall.adapters.base import LaunchItem
from termrecall.adapters.registry import create_adapter, detect_adapter
from termrecall.backends import candidates_from_timestamp, relative_time


def _matches_query(cand, query: str) -> bool:
    """True if a candidate matches a free-form query string.

    Matches on: tool name, cwd (any path component), or session id prefix.
    Case-insensitive substring match.
    """
    q = query.strip().lower()
    if not q:
        return True
    if q in cand.tool.lower():
        return True
    # Match any path component of the cwd.
    cwd_lower = cand.cwd.lower()
    if q in cwd_lower:
        return True
    # Match session id prefix.
    if cand.session_id.lower().startswith(q):
        return True
    return False


def run_smart_restore(stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    """Entry point: `termrecall restore` with no flags.

    Shows the 15 most-recent sessions, accepts free-form input, and launches.
    """
    home = Path.home()
    cands = candidates_from_timestamp(home)

    if not cands:
        print("No sessions found.", file=stdout)
        print("Run codex, pi, hermes, or claude at least once — their session", file=stdout)
        print("files are what termrecall reads.", file=stdout)
        return 1

    # Show the top 15 most recent (not all 300+).
    MAX_SHOW = 15
    shown = cands[:MAX_SHOW]

    print(f"\n  Recent sessions ({len(shown)} shown, {len(cands)} total):", file=stdout)
    print(file=stdout)
    for idx, c in enumerate(shown, 1):
        ago = relative_time(c.last_activity)
        # Short folder name (last path component).
        folder = Path(c.cwd).name if c.cwd else "?"
        summary = c.summary[:50] if c.summary else ""
        print(f"  {idx:>2}. {ago:8s}  {c.tool:7s}  {folder}", file=stdout)
        if summary:
            print(f"      {summary}", file=stdout)
    print(file=stdout)
    print(f"  Type numbers (1,2,3), a tool name (pi), a folder name (api_scraping),", file=stdout)
    print(f"  or Enter to cancel.", file=stdout)
    if len(cands) > MAX_SHOW:
        print(f"  ({len(cands) - MAX_SHOW} more not shown — type a filter to narrow.)", file=stdout)
    print(file=stdout)
    print("  > ", end="", file=stdout)

    answer = stdin.readline()
    if answer is None or not answer.strip():
        print("Cancelled.", file=stderr)
        return 2

    raw = answer.strip()

    # If it's all numbers + commas/spaces → direct selection by number.
    tokens = [t.strip() for t in raw.replace(",", " ").split()]
    all_numbers = all(t.isdigit() for t in tokens) if tokens else False

    if all_numbers:
        nums = [int(t) for t in tokens]
        if any(n < 1 or n > len(shown) for n in nums):
            print(f"  Out of range. Pick 1-{len(shown)}.", file=stderr)
            return 3
        selected = [shown[n - 1] for n in nums]
    else:
        # Free-form filter: match tool/folder/session-id across ALL sessions.
        selected = [c for c in cands if _matches_query(c, raw)]
        if not selected:
            print(f"  No sessions matched '{raw}'.", file=stderr)
            return 1
        if len(selected) > MAX_SHOW:
            # Too many matches — show them and let the user pick.
            print(f"\n  {len(selected)} sessions matched '{raw}'. Top {MAX_SHOW}:", file=stdout)
            for idx, c in enumerate(selected[:MAX_SHOW], 1):
                ago = relative_time(c.last_activity)
                folder = Path(c.cwd).name if c.cwd else "?"
                summary = c.summary[:50] if c.summary else ""
                print(f"  {idx:>2}. {ago:8s}  {c.tool:7s}  {folder}", file=stdout)
                if summary:
                    print(f"      {summary}", file=stdout)
            print(f"\n  Type numbers to pick, or Enter to cancel: ", file=stdout)
            print("  > ", end="", file=stdout)
            answer2 = stdin.readline()
            if answer2 is None or not answer2.strip():
                print("Cancelled.", file=stderr)
                return 2
            tokens2 = [t.strip() for t in answer2.strip().replace(",", " ").split()]
            if not all(t.isdigit() for t in tokens2):
                print("  Please type numbers.", file=stderr)
                return 3
            nums2 = [int(t) for t in tokens2]
            if any(n < 1 or n > min(len(selected), MAX_SHOW) for n in nums2):
                print(f"  Out of range.", file=stderr)
                return 3
            selected = [selected[n - 1] for n in nums2]

    if not selected:
        print("Nothing selected.", file=stderr)
        return 1

    # Confirm what will be restored.
    print(f"\n  Restoring {len(selected)} session(s):", file=stdout)
    for c in selected:
        ago = relative_time(c.last_activity)
        folder = Path(c.cwd).name if c.cwd else "?"
        print(f"    {c.tool:7s}  {folder}  ({ago})", file=stdout)
    print(f"\n  Proceed? [Y/n] ", end="", file=stdout)
    confirm = stdin.readline()
    if confirm and confirm.strip().lower() in {"n", "no"}:
        print("Cancelled.", file=stderr)
        return 2

    # Launch terminal tabs.
    adapter_name = detect_adapter() or "gnome-terminal"
    adapter = create_adapter(adapter_name)
    if adapter is None:
        print(f"No supported terminal found ({adapter_name}).", file=stderr)
        return 3

    import time as _time
    launch_items: list[LaunchItem] = []
    for c in selected:
        cwd = Path(c.cwd)
        if not cwd.is_dir():
            print(f"  Warning: {c.cwd} no longer exists — skipping.", file=stderr)
            continue
        launch_items.append(LaunchItem(
            item_id=c.item_id,
            cwd=cwd,
            approved_command=c.resume_command or None,
        ))

    if not launch_items:
        print("No restorable items (all folders missing).", file=stderr)
        return 1

    actions = adapter.plan(tuple(launch_items))
    print(f"\n  Opening {len(launch_items)} tab(s)...", file=stdout)
    outcomes = adapter.execute(actions, attempt_id=f"smart-{int(_time.time())}")
    failed = False
    for outcome in outcomes:
        kind = outcome.kind.value
        msg = outcome.message if outcome.message else ""
        status_icon = "✓" if kind == "success" else "✗"
        print(f"    {status_icon} {outcome.item_id}: {msg}", file=stdout)
        failed = failed or kind in {"failure", "warning"}

    print("\n  Done." if not failed else "\n  Done with some failures.", file=stdout)
    return 1 if failed else 0

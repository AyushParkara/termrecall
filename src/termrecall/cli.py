# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import argparse
import asyncio
import fcntl
import json
import os
import shutil
import signal
import stat
import sys
import time
import secrets
from collections.abc import Awaitable, Callable, Sequence
from contextlib import redirect_stderr, suppress
from dataclasses import replace
from pathlib import Path
from typing import TextIO

from termrecall.client import ServiceClient, ServiceUnavailable
from termrecall.backends import RestoreCandidate, candidates_from_timestamp, relative_time
from termrecall.classifier import _parse_one_simple_command
from termrecall.model import OutcomeKind, RestorationLevel
from termrecall.sessions import clean_preview
from termrecall.paths import XDGPaths, resolve_paths
from termrecall.protocol import (
    MAX_ITEMS,
    DiscardRequest,
    DiscardResponse,
    ErrorCode,
    ErrorResponse,
    RecoveryItemView,
    RestoreExecuteRequest,
    RestoreListRequest,
    RestoreListResponse,
    RestoreOptionView,
    RestoreOptionsRequest,
    RestoreOptionsResponse,
    RestoreResultResponse,
    RestoreRetryRequest,
    SnapshotRequest,
    SnapshotResponse,
    StatusRequest,
    StatusResponse,
)

EXIT_OK = 0
EXIT_WARNING = 1
EXIT_REFUSED = 2
EXIT_FAILURE = 3
MAX_CHOOSER_CONFIG_BYTES = 4096
_CONFIG_NAME = "config.json"


class _UniqueStore(argparse.Action):
    """Store an option value exactly once; reject duplicate occurrences."""

    def __call__(self, parser, namespace, values, option_string=None) -> None:  # type: ignore[override]
        if getattr(namespace, f"_seen_{self.dest}", False):
            parser.error(f"{option_string} must occur at most once")
        setattr(namespace, f"_seen_{self.dest}", True)
        setattr(namespace, self.dest, values)


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number: {value!r}") from None
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def build_parser() -> argparse.ArgumentParser:
    from termrecall import __version__

    parser = argparse.ArgumentParser(prog="termrecall")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(
        dest="command",
        required=True,
        metavar="{status,snapshot,list,restore,gui,sessions,discard,doctor,setup,autostart,uninstall,chooser}",
    )
    commands.add_parser("status", help="show service and durability status")
    commands.add_parser("snapshot", help="synchronously save current state")
    commands.add_parser("pi-extension-path", help="print the installed Pi capture extension path")
    commands.add_parser("kitty-watcher-path", help="print the installed Kitty layout watcher path")
    commands.add_parser("gtk-layout-path", help="print the installed GTK 3 terminal layout module path")
    commands.add_parser("codex-hook-command", help="print the command for the optional Codex SessionStart hook")
    commands.add_parser("list", help="list recoverable terminal items")
    gui = commands.add_parser("gui", help="open the desktop restore picker")
    gui_mode = gui.add_mutually_exclusive_group()
    gui_mode.add_argument("--workspace", action="store_true", help="start on the captured workspace")
    gui_mode.add_argument("--print-launcher", action="store_true", help="print an app menu desktop entry")
    restore = commands.add_parser("restore", help="restore selected terminal items")
    selection = restore.add_mutually_exclusive_group()
    selection.add_argument("--all", action="store_true", help="select every item")
    selection.add_argument("--retry", metavar="ATTEMPT", help="retry an incomplete attempt")
    restore.add_argument("--directory-only", action="store_true", help="never rerun commands")
    restore.add_argument("--backend", choices=("auto", "capture", "timestamp"), default="auto",
        help="session source: auto = background server if running, else timestamp fallback; capture = background server only; timestamp = tool stores only, no server")
    restore.add_argument("--confirm-all-history", action="store_true",
        help="allow --all to select every historical session in timestamp mode")
    discard = commands.add_parser("discard", help="permanently discard one recovery workspace")
    discard.add_argument("workspace")
    discard.add_argument("--yes", action="store_true", help="skip typed confirmation")
    sessions = commands.add_parser("sessions", help="list restorable agent sessions from tool stores (no server needed)")
    sessions.add_argument("--tool", help="filter by tool name (e.g. codex, pi)")
    sessions.add_argument("--cwd", help="only sessions in this directory")
    sessions.add_argument("--limit", type=_positive_int, default=20, help="max sessions to show (1 or more)")
    sessions.add_argument("--json", action="store_true", help="print the sessions as a JSON array")
    doctor = commands.add_parser("doctor", help="check local integration and safety")
    doctor.add_argument("--cleanup-stale-socket", action="store_true", help="remove only a lock-verified stale socket")
    setup = commands.add_parser("setup", help="configure installed Bash, autostart, and chooser integrations")
    setup.add_argument("--bash", choices=("enable", "disable", "preserve"), default="preserve", action=_UniqueStore)
    setup.add_argument("--autostart", choices=("enable", "disable", "preserve"), default="preserve", action=_UniqueStore)
    setup.add_argument("--chooser", choices=("enable", "disable", "preserve"), default="preserve", action=_UniqueStore)
    setup.add_argument("--layout", choices=("enable", "disable", "preserve"), default="preserve", action=_UniqueStore)
    setup.add_argument("--dry-run", action="store_true", help="render the integration plan without writing")
    autostart = commands.add_parser("autostart", help="enable or disable the Cinnamon autostart entry")
    autostart.add_argument("setting", choices=("enable", "disable"))
    uninstall = commands.add_parser("uninstall", help="remove installed TermRecall integrations and application")
    uninstall.add_argument("--yes", action="store_true", help="noninteractive full application removal")
    uninstall.add_argument("--purge-state", action="store_true", help="also permanently purge recovery state (requires --yes)")
    chooser = commands.add_parser("chooser", help="configure the login restore chooser")
    chooser.add_argument("setting", choices=("enable", "disable"))
    commands.add_parser("login-coordinator", help=argparse.SUPPRESS)
    commands._choices_actions = [
        action for action in commands._choices_actions
        if action.dest != "login-coordinator"
    ]
    return parser


def _paths() -> XDGPaths:
    return resolve_paths(os.environ, os.getuid(), Path.home())


def _service_client() -> ServiceClient:
    return ServiceClient(_paths().runtime_dir / "service.sock")


def _capture_socket_available() -> bool:
    try:
        metadata = (_paths().runtime_dir / "service.sock").lstat()
    except (OSError, ValueError):
        return False
    return stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == os.getuid()


def _safe_value(value: object) -> str:
    return str(getattr(value, "value", value))


def _print_error(response: ErrorResponse, stderr: TextIO) -> int:
    if response.error.code is ErrorCode.ADAPTER_UNAVAILABLE:
        print("only GNOME Terminal is supported", file=stderr)
    else:
        print(f"error: {response.error.message}", file=stderr)
    return EXIT_FAILURE


_SERVICE_HINT = (
    "hint: saved conversations work without the capture service: "
    "termrecall sessions, or termrecall restore --backend timestamp"
)


def _print_service_error(exc: Exception, stderr: TextIO) -> None:
    print(f"error: {exc}", file=stderr)
    if isinstance(exc, ServiceUnavailable):
        print(_SERVICE_HINT, file=stderr)


def _request(client: ServiceClient, request: object, stderr: TextIO) -> object | None:
    try:
        response = client.request(request)  # type: ignore[arg-type]
    except (ServiceUnavailable, ValueError) as exc:
        _print_service_error(exc, stderr)
        return None
    if isinstance(response, ErrorResponse):
        _print_error(response, stderr)
    return response


def _status(client: ServiceClient, stdout: TextIO, stderr: TextIO) -> int:
    response = _request(client, StatusRequest(), stderr)
    if not isinstance(response, StatusResponse):
        return EXIT_FAILURE
    print("service: reachable", file=stdout)
    print(f"registered shells: {response.registered_shells}", file=stdout)
    print(f"dirty/durable generation: {response.dirty_generation}/{response.durable_generation}", file=stdout)
    print(f"write active: {'yes' if response.write_active else 'no'}", file=stdout)
    print(f"recovery items: {response.recovery_item_count}", file=stdout)
    if response.last_error is not None:
        print(f"last write error: {_safe_value(response.last_error)}", file=stdout)
    for diagnostic in response.diagnostics:
        print(f"diagnostic: {_safe_value(diagnostic)}", file=stdout)
    degraded = (
        response.durability_degraded
        or response.dirty_generation > response.durable_generation
        or response.last_error is not None
        or bool(response.diagnostics)
    )
    print(f"durability: {'degraded' if degraded else 'healthy'}", file=stdout)
    # Also show the timestamp (server-less) backend availability, so the user
    # knows restore works even without the server.
    try:
        from termrecall.backends import candidates_from_timestamp, relative_time
        from pathlib import Path
        cands = candidates_from_timestamp(Path.home())
        if cands:
            top = cands[0]
            print(f"timestamp backend: {len(cands)} restorable session(s) (no server needed)", file=stdout)
            print(f"  most recent: {relative_time(top.last_activity)} [{top.tool}] {top.cwd}", file=stdout)
        else:
            print("timestamp backend: no sessions found in tool stores", file=stdout)
    except Exception:
        pass
    return EXIT_WARNING if degraded else EXIT_OK


def _snapshot(client: ServiceClient, stdout: TextIO, stderr: TextIO) -> int:
    response = _request(client, SnapshotRequest(), stderr)
    if not isinstance(response, SnapshotResponse):
        return EXIT_FAILURE
    print(f"snapshot saved at durable generation {response.durable_generation}", file=stdout)
    return EXIT_OK


def _resume_display_for_item(item: RecoveryItemView) -> tuple[str, str, int, str]:
    """Return the server-authoritative resume plan for display.

    Uses the resume_command/resume_summary/resume_session_count the server
    populated in _recovery_view, so the UI shows exactly what build_attempt will
    run — no client-side recomputation that could diverge.  Returns
    (resume_command, summary, session_count, tool_name).  When the item is not
    a resume-capable tool, resume_command is "" and tool_name is the plain
    executable for the replay-warning fallback.
    """
    if item.resume_command:
        # Tool name is the first token of the resume command.
        tool = item.resume_command.split(" ", 1)[0] if item.resume_command else ""
        return item.resume_command, item.resume_summary, item.resume_session_count, tool
    # No resume plan: plain replayable command.
    command_text = item.replay_display.value if item.replay_display else ""
    tool = ""
    if command_text:
        try:
            tool = _parse_one_simple_command(command_text).executable
        except ValueError:
            tool = ""
    return command_text, "", 0, tool


def _show_item(item: RecoveryItemView, stdout: TextIO) -> None:
    print(f"  {item.item_id} (shell {item.shell_id})", file=stdout)
    print(f"    restoration level: {item.level.value.upper()}", file=stdout)
    print(f"    reason: {_safe_value(item.reason)}", file=stdout)
    print(f"    directory: {item.directory}", file=stdout)
    if item.directory_warning is not None:
        print(f"    directory warning: {_safe_value(item.directory_warning)}", file=stdout)
    if item.launch_uncertain:
        print(f"    {_uncertain_launch_hint(item)}", file=stdout)
    if item.agent_tool:
        print(f"    agent: {item.agent_tool}", file=stdout)
        if item.bound_session_id:
            print(f"    captured conversation: {item.bound_session_id}", file=stdout)
        else:
            print("    choose a saved conversation or open the directory only", file=stdout)
    elif item.replay_display is not None:
        # The server pre-resolves resume_command/summary/session_count (single
        # source of truth).  An empty resume_command means this is a plain
        # replayable command, not a resume-capable tool.
        resume_command = item.resume_command
        summary = item.resume_summary
        session_count = item.resume_session_count
        if resume_command and session_count > 0:
            # Session-persistent tool: show what will actually run + context.
            print(f"    will resume: {resume_command}", file=stdout)
            if summary:
                print(f"    session summary: {summary}", file=stdout)
            print(f"    sessions in this directory: {session_count} (most recent selected)", file=stdout)
        elif resume_command:
            # Resume-capable tool but no stored session found yet.
            print(f"    will resume: {resume_command}", file=stdout)
            print("    note: no matching session found; will start fresh", file=stdout)
        else:
            # Plain replayable command (no resume semantics).
            print(f"    active command: {_safe_value(item.replay_display)}", file=stdout)
            print("    warning: this command would be restarted, not resumed", file=stdout)
    elif item.level.value == "partial":
        print("    warning: only the terminal and directory can be restored", file=stdout)


def _fetch_workspace(client: ServiceClient, request: RestoreListRequest | None = None) -> object:
    request = request or RestoreListRequest()
    first = client.request(request)
    if not isinstance(first, RestoreListResponse) or first.next_offset is None:
        return first
    items = list(first.items)
    item_ids = {item.item_id for item in items}
    page = first
    while page.next_offset is not None:
        if first.workspace_id is None or first.roster_token is None or page.next_offset != len(items):
            raise ServiceUnavailable("service returned an invalid recovery page")
        page = client.request(RestoreListRequest(
            first.workspace_id, request.attempt_id, page.next_offset, first.roster_token,
        ))
        if isinstance(page, ErrorResponse):
            return page
        if not isinstance(page, RestoreListResponse):
            raise ServiceUnavailable("service returned an invalid recovery page")
        if (page.workspace_id, page.roster_token, page.captured_at) != (first.workspace_id, first.roster_token, first.captured_at):
            raise ServiceUnavailable("captured workspace changed while it was being listed")
        page_ids = {item.item_id for item in page.items}
        if not page_ids or item_ids & page_ids or len(items) + len(page.items) > MAX_ITEMS:
            raise ServiceUnavailable("service returned an invalid recovery page")
        items.extend(page.items)
        item_ids.update(page_ids)
    return replace(first, items=tuple(items), next_offset=None, roster_token=None)


def _show_capture_age(response: RestoreListResponse, stdout: TextIO) -> None:
    if response.captured_at:
        print(f"Last capture {relative_time(response.captured_at)} ({response.captured_at})", file=stdout)


def _list_response(
    client: ServiceClient,
    stdout: TextIO,
    stderr: TextIO,
    *,
    display: bool,
    request: RestoreListRequest | None = None,
) -> RestoreListResponse | None:
    try:
        response = _fetch_workspace(client, request)
    except (ServiceUnavailable, ValueError) as exc:
        _print_service_error(exc, stderr)
        return None
    if isinstance(response, ErrorResponse):
        _print_error(response, stderr)
    if not isinstance(response, RestoreListResponse):
        return None
    if response.workspace_id is None:
        if display:
            print("no recovery workspace is available", file=stdout)
        return response
    if display:
        print(f"workspace: {response.workspace_id}", file=stdout)
        _show_capture_age(response, stdout)
        for item in response.items:
            _show_item(item, stdout)
        for diagnostic in response.diagnostics:
            print(f"diagnostic: {_safe_value(diagnostic)}", file=stdout)
    return response


def _readline(stdin: TextIO) -> str | None:
    try:
        value = stdin.readline()
    except KeyboardInterrupt:
        raise
    return None if value == "" else value.rstrip("\r\n")


def _uncertain_launch_hint(item: RecoveryItemView) -> str:
    if item.uncertain_attempt_id:
        return f"Prior launch unconfirmed. Check existing tabs, then run termrecall restore --retry {item.uncertain_attempt_id}."
    return "Prior launch unconfirmed. Check existing tabs before retrying the restore attempt."


def _select_items(items: Sequence[RecoveryItemView], stdin: TextIO, stdout: TextIO) -> tuple[str, ...] | None:
    from termrecall.smart_restore import selection_numbers

    for index, item in enumerate(items, 1):
        print(f"{index}: {item.item_id} — {item.directory} [{item.level.value.upper()}]", file=stdout)
        if item.launch_uncertain:
            print(f"    {_uncertain_launch_hint(item)}", file=stdout)
    print("Select item numbers (1,2,5), or press Enter to cancel: ", end="", file=stdout, flush=True)
    answer = _readline(stdin)
    if answer is None or not answer.strip():
        return None
    indices = selection_numbers(answer, len(items))
    if indices is None:
        return None
    return tuple(items[index - 1].item_id for index in indices)


def _requires_interactive_approval(
    items: Sequence[RecoveryItemView],
) -> bool:
    return any(
        item.agent_tool or (item.replay_eligible and item.replay_display is not None)
        for item in items
    )


def _capture_action_choice(prompt: str, stdin: TextIO, stdout: TextIO) -> bool | None:
    print(f"{prompt} [y/N, q cancels batch] ", end="", file=stdout, flush=True)
    answer = _readline(stdin)
    if answer is None or answer.strip().casefold() in {"q", "quit", "cancel"}:
        return None
    return answer.strip().casefold() in {"y", "yes"}


def _show_result(response: RestoreResultResponse, stdout: TextIO) -> int:
    print(f"restore attempt: {response.attempt_id}", file=stdout)
    if response.summary is not None:
        summary = response.summary
        print(
            f"Restore outcomes: {summary.success} opened, {summary.warning} with warnings, "
            f"{summary.skip} skipped, {summary.failure} failed, {summary.uncertain} unconfirmed.",
            file=stdout,
        )
        if summary.remaining:
            print(f"{summary.remaining} recovery items remain. Run termrecall list to inspect them.", file=stdout)
            if summary.uncertain:
                print(f"Check existing tabs before retrying with termrecall restore --retry {response.attempt_id}.", file=stdout)
            elif summary.skip or summary.failure:
                print(f"Retry this attempt with termrecall restore --retry {response.attempt_id}.", file=stdout)
            return EXIT_WARNING
    for outcome in response.outcomes:
        print(f"  {outcome.item_id}: {outcome.kind.value} ({_safe_value(outcome.message)})", file=stdout)
    if response.remaining_item_ids:
        remaining = len(response.remaining_item_ids)
        noun = "item remains" if remaining == 1 else "items remain"
        print(f"{remaining} recovery {noun}. Run termrecall list to inspect the workspace.", file=stdout)
        kinds = {outcome.kind for outcome in response.outcomes}
        if OutcomeKind.UNCERTAIN in kinds:
            print(f"Check existing tabs before retrying with termrecall restore --retry {response.attempt_id}.",
                  file=stdout)
        elif kinds & {OutcomeKind.SKIP, OutcomeKind.FAILURE}:
            print(f"Retry this attempt with termrecall restore --retry {response.attempt_id}.", file=stdout)
        return EXIT_WARNING
    print("restore state saved", file=stdout)
    return EXIT_OK


def _choose_capture_conversation(
    client: ServiceClient, workspace_id: str, item: RecoveryItemView, stdin: TextIO,
    stdout: TextIO, stderr: TextIO,
) -> tuple[bool, RestoreOptionView | None]:
    offsets = [0]
    print(f"Choose a saved {item.agent_tool} conversation in {clean_preview(item.directory)}.", file=stdout)
    while True:
        page = _request(client, RestoreOptionsRequest(workspace_id, item.item_id, offsets[-1]), stderr)
        if not isinstance(page, RestoreOptionsResponse) or (page.tool, page.directory) != (item.agent_tool, item.directory):
            return False, None
        if not page.options:
            print(f"No resumable conversation for {item.item_id}. Opening the directory only.", file=stdout)
            return True, None
        print(f"Saved conversations, page {len(offsets)}", file=stdout)
        for number, option in enumerate(page.options, 1):
            print(f"  {number}. {relative_time(option.last_activity)}  {option.session_id}", file=stdout)
            if option.summary:
                print(f"     {clean_preview(option.summary)}", file=stdout)
        for_navigation = []
        if page.next_offset is not None and page.next_offset > offsets[-1]:
            for_navigation.append("n next page")
        if len(offsets) > 1:
            for_navigation.append("p previous page")
        menu = ", ".join(["number", *for_navigation, "0 directory only", "q cancel batch"])
        while True:
            print(f"Choose [{menu}] ", end="", file=stdout, flush=True)
            answer = _readline(stdin)
            if answer is None or answer.strip().casefold() in {"q", "quit", "cancel"}:
                return False, None
            choice = answer.strip().casefold()
            if choice == "0":
                return True, None
            if choice == "n" and page.next_offset is not None and page.next_offset > offsets[-1]:
                offsets.append(page.next_offset)
                break
            if choice == "p" and len(offsets) > 1:
                offsets.pop()
                break
            if choice.isascii() and choice.isdecimal() and len(choice) <= 2 and 1 <= int(choice) <= len(page.options):
                return True, page.options[int(choice) - 1]


def _capture_approvals(
    client: ServiceClient, workspace_id: str, items: Sequence[RecoveryItemView], stdin: TextIO,
    stdout: TextIO, stderr: TextIO, *, directory_only: bool, attempt_id: str | None = None,
) -> tuple[tuple[str, ...], tuple[tuple[str, str], ...], list[tuple[str, str]]] | None:
    approvals: list[str] = []
    choices: list[tuple[str, str]] = []
    preview: list[tuple[str, str]] = []
    for item in items:
        action = "Open directory only"
        if item.level is RestorationLevel.UNAVAILABLE:
            action = "Unavailable terminal adapter"
        elif directory_only or item.directory_warning:
            if item.directory_warning:
                action += " (fallback directory)"
        elif item.agent_tool:
            session_id = item.bound_session_id
            token = ""
            if item.retry_resume_key:
                page = _request(client, RestoreOptionsRequest(workspace_id, item.item_id, attempt_id=attempt_id), stderr)
                if not isinstance(page, RestoreOptionsResponse) or (page.tool, page.directory) != (item.agent_tool, item.directory):
                    return None
                preferred = next((entry for entry in page.options if entry.token == item.retry_resume_key), None)
                if preferred is None:
                    print(f"Previously selected conversation unavailable for {item.item_id}.", file=stdout)
                    session_id = ""
                else:
                    session_id, token = preferred.session_id, preferred.token
            if session_id:
                use_session = _capture_action_choice(
                    f"Resume {item.agent_tool} conversation {session_id}?", stdin, stdout,
                )
                if use_session is None:
                    return None
            else:
                proceed, chosen = _choose_capture_conversation(client, workspace_id, item, stdin, stdout, stderr)
                if not proceed:
                    return None
                use_session = chosen is not None
                if chosen is not None:
                    session_id, token = chosen.session_id, chosen.token
            if use_session:
                approvals.append(item.item_id)
                if token:
                    choices.append((item.item_id, token))
                action = f"Resume {item.agent_tool} {session_id}"
        elif item.replay_eligible and item.replay_display is not None:
            command = clean_preview(_safe_value(item.replay_display))
            restart = _capture_action_choice(f"Restart command {command} for {item.item_id}?", stdin, stdout)
            if restart is None:
                return None
            if restart:
                approvals.append(item.item_id)
                action = f"Restart command {command}"
        preview.append((action, item.directory))
    return tuple(approvals), tuple(choices), preview


def _restore_from_timestamp(args: argparse.Namespace, stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    from termrecall.smart_restore import run_smart_restore

    if args.retry:
        print("timestamp backend does not support --retry; use the capture backend", file=stderr)
        return EXIT_FAILURE
    if args.all and not args.confirm_all_history:
        print("refusing --all in timestamp mode without --confirm-all-history", file=stderr)
        return EXIT_REFUSED
    try:
        return run_smart_restore(
            stdin, stdout, stderr, select_all=args.all, directory_only=args.directory_only,
        )
    except KeyboardInterrupt:
        print("restore cancelled; no command was approved", file=stderr)
        return EXIT_REFUSED


def _bare_restore(args: argparse.Namespace, stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    from termrecall.smart_restore import terminal_heading

    if not stdin.isatty() or not _capture_socket_available():
        return _restore_from_timestamp(args, stdin, stdout, stderr)
    try:
        client = _service_client()
        listed = _fetch_workspace(client)
    except (ServiceUnavailable, OSError, ValueError):
        return _restore_from_timestamp(args, stdin, stdout, stderr)
    if not isinstance(listed, RestoreListResponse) or not listed.workspace_id or not listed.items:
        return _restore_from_timestamp(args, stdin, stdout, stderr)

    count = len(listed.items)
    print(f"\n  {terminal_heading('TermRecall', stdout)}", file=stdout)
    print(f"\n  1  Captured workspace · {count} {'tab' if count == 1 else 'tabs'}", file=stdout)
    print("     Reopen tabs from your last capture.", file=stdout)
    print("\n  2  Saved conversations", file=stdout)
    print("     Resume conversations from your local agent history.", file=stdout)
    while True:
        print("\n  Choose a source [1, 2, q to cancel] ", end="", file=stdout, flush=True)
        choice = stdin.readline().strip().casefold()
        if choice == "1":
            result = _restore(args, client, stdin, stdout, stderr, listed=listed, smart_picker=True)
            if result in (EXIT_OK, EXIT_WARNING):
                print("\n  To browse saved conversations, run termrecall restore --backend timestamp.", file=stdout)
            return result
        if choice == "2":
            return _restore_from_timestamp(args, stdin, stdout, stderr)
        if choice in {"", "q"}:
            print("Restore cancelled.", file=stderr)
            return EXIT_REFUSED
        print("Enter 1, 2, or q.", file=stderr)


def _restore(
    args: argparse.Namespace, client: ServiceClient, stdin: TextIO, stdout: TextIO, stderr: TextIO,
    *, listed: RestoreListResponse | None = None, smart_picker: bool = False,
) -> int:
    # Timestamp backend is fully server-less (reads the tools' own stores).
    # auto/capture go through the background server, falling back to the
    # timestamp candidates only when the server has no workspace to offer.
    backend = getattr(args, "backend", "auto")
    if backend == "timestamp":
        return _restore_from_timestamp(args, stdin, stdout, stderr)
    if listed is None:
        listed = _list_response(client, stdout, stderr, display=False)
    if listed is None:
        if backend == "auto":
            # The capture server is optional in auto mode.  A stopped daemon,
            # missing socket, or transient service error must not prevent the
            # server-less timestamp restore path from working.
            return _restore_from_timestamp(args, stdin, stdout, stderr)
        return EXIT_FAILURE
    if listed.workspace_id is None:
        if backend == "auto":
            # No captured workspace: fall back to timestamp discovery so the
            # default remains resilient when no crash-time capture exists.
            return _restore_from_timestamp(args, stdin, stdout, stderr)
        print("capture backend: no recovery workspace is available", file=stderr)
        return EXIT_WARNING
    _show_capture_age(listed, stdout)
    try:
        if args.retry:
            retry_listed = _list_response(
                client,
                stdout,
                stderr,
                display=False,
                request=RestoreListRequest(listed.workspace_id, args.retry),
            )
            if retry_listed is None or retry_listed.workspace_id is None:
                return EXIT_FAILURE
            listed = retry_listed
            selected_items = tuple(listed.items)
            uncertain = any(item.launch_uncertain for item in listed.items)
            if uncertain:
                if not stdin.isatty():
                    print("Retrying an uncertain launch requires an interactive terminal.", file=stderr)
                    return EXIT_REFUSED
                print("Some tabs may already be open. Retry anyway? [y/N] ",
                      end="", file=stdout, flush=True)
                if stdin.readline().strip().casefold() not in {"y", "yes"}:
                    print("Restore cancelled.", file=stderr)
                    return EXIT_REFUSED
        else:
            if args.all:
                selected_ids = tuple(item.item_id for item in listed.items)
            else:
                if not stdin.isatty():
                    print("restore refused: item selection requires an interactive terminal", file=stderr)
                    return EXIT_REFUSED
                if smart_picker:
                    from termrecall.smart_restore import select_candidates

                    rows = [
                        RestoreCandidate(
                            item.item_id,
                            item.agent_tool or _resume_display_for_item(item)[3],
                            item.bound_session_id,
                            item.directory,
                            (_uncertain_launch_hint(item) if item.launch_uncertain else item.resume_summary),
                            "", listed.captured_at or "", item.resume_command, "capture",
                        )
                        for item in listed.items
                    ]
                    batch = select_candidates(rows, stdin, stdout, stderr)
                    if not batch:
                        return EXIT_REFUSED
                    selected_ids = tuple(row.item_id for row in batch)
                else:
                    selected_ids = _select_items(listed.items, stdin, stdout)
                if selected_ids is None:
                    print("restore cancelled; no command was approved", file=stderr)
                    return EXIT_REFUSED
            items_by_id = {item.item_id: item for item in listed.items}
            selected_items = tuple(items_by_id[item_id] for item_id in selected_ids)
            uncertain_hints = dict.fromkeys(_uncertain_launch_hint(item) for item in selected_items if item.launch_uncertain)
            if uncertain_hints:
                for hint in uncertain_hints:
                    print(hint, file=stderr)
                return EXIT_REFUSED
        if not args.directory_only and not stdin.isatty() and _requires_interactive_approval(selected_items):
            print("restore refused: command approval requires an interactive terminal", file=stderr)
            return EXIT_REFUSED
        captured = _capture_approvals(
            client, listed.workspace_id, selected_items, stdin, stdout, stderr,
            directory_only=args.directory_only, attempt_id=args.retry,
        )
        if captured is None:
            print("Restore cancelled.", file=stderr)
            return EXIT_REFUSED
        approved, choices, preview = captured
        if stdin.isatty():
            from termrecall.smart_restore import approve_batch

            if not approve_batch(preview, stdin, stdout):
                print("Restore cancelled.", file=stderr)
                return EXIT_REFUSED
        if args.retry:
            request = RestoreRetryRequest(listed.workspace_id, args.retry, approved, choices, uncertain)
        else:
            request = RestoreExecuteRequest(listed.workspace_id, selected_ids, approved, choices)
    except KeyboardInterrupt:
        print("restore cancelled; no command was approved", file=stderr)
        return EXIT_REFUSED
    response = _request(client, request, stderr)
    if not isinstance(response, RestoreResultResponse):
        return EXIT_FAILURE
    return _show_result(response, stdout)


def _sessions(args: argparse.Namespace, stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    """List saved conversations directly from the tools' local stores."""
    from termrecall.smart_restore import terminal_text

    from termrecall.sessions import truncated_stores

    cands = candidates_from_timestamp(Path.home())
    for store, kept, found in truncated_stores():
        print(f"note: read the newest {kept} of {found} files in {terminal_text(store)}; older ones are not listed", file=stderr)
    if args.tool:
        cands = [c for c in cands if c.tool.casefold() == args.tool.casefold()]
    if args.cwd:
        target = os.path.abspath(os.path.expanduser(args.cwd))
        cands = [c for c in cands if os.path.normpath(c.cwd) == target]
    cands = cands[:args.limit]
    if args.json:
        fields = ("tool", "session_id", "cwd", "title", "summary", "first_activity", "last_activity",
                  "resume_command", "unavailable_reason", "store", "source_path")
        rows = [{name: getattr(c, name) for name in fields} for c in cands]
        print(json.dumps(rows, ensure_ascii=False, indent=2), file=stdout)
        return EXIT_OK if cands else EXIT_WARNING
    if not cands:
        print("no restorable sessions found", file=stdout)
        return EXIT_WARNING
    noun = "conversation" if len(cands) == 1 else "conversations"
    print(f"{len(cands)} saved {noun}", file=stdout)
    for idx, c in enumerate(cands, 1):
        ago = relative_time(c.last_activity)
        print(f"  {idx}. {terminal_text(c.tool)}  ·  {ago}  ·  {terminal_text(c.session_id)}", file=stdout)
        print(f"     {terminal_text(c.cwd)}", file=stdout)
        if preview := clean_preview(c.title or c.summary):
            print(f"     {preview}", file=stdout)
        if c.resume_command:
            print(f"     Resume command · {terminal_text(c.resume_command)}", file=stdout)
        elif c.unavailable_reason:
            print(f"     {terminal_text(c.unavailable_reason)}", file=stdout)
    print("\nOpen the picker with termrecall restore --backend timestamp", file=stdout)
    return EXIT_OK


def _discard(args: argparse.Namespace, client: ServiceClient, stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    listed = _list_response(client, stdout, stderr, display=False)
    if listed is None:
        return EXIT_FAILURE
    if listed.workspace_id != args.workspace:
        print("refused: workspace does not match the current recovery workspace", file=stderr)
        return EXIT_REFUSED
    print(f"This permanently deletes {len(listed.items)} recovery items from workspace {args.workspace}.", file=stdout)
    if not args.yes:
        print(f"Type 'discard {args.workspace}' to continue: ", end="", file=stdout)
        try:
            answer = _readline(stdin)
        except KeyboardInterrupt:
            answer = None
        if answer != f"discard {args.workspace}":
            print("discard refused; recovery remains available", file=stderr)
            return EXIT_REFUSED
    response = _request(client, DiscardRequest(args.workspace, True), stderr)
    if not isinstance(response, DiscardResponse):
        return EXIT_FAILURE
    print(f"discarded workspace {response.workspace_id}", file=stdout)
    return EXIT_OK


def _open_config_directory(path: Path, *, create: bool) -> int:
    absolute = path.absolute()
    name = absolute.name
    if not name or name in (".", ".."):
        raise OSError("unsafe chooser configuration directory")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent_fd = os.open(absolute.anchor, flags)
    try:
        for component in absolute.parent.parts[1:]:
            try:
                next_fd = os.open(component, flags, dir_fd=parent_fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(component, mode=0o700, dir_fd=parent_fd)
                next_fd = os.open(component, flags, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = next_fd
        try:
            config_fd = os.open(name, flags, dir_fd=parent_fd)
        except FileNotFoundError:
            if not create:
                raise
            os.mkdir(name, mode=0o700, dir_fd=parent_fd)
            config_fd = os.open(name, flags, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)
    metadata = os.fstat(config_fd)
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        os.close(config_fd)
        raise OSError("unsafe chooser configuration directory")
    return config_fd


def login_chooser_enabled(paths: XDGPaths) -> bool:
    config_fd: int | None = None
    file_fd: int | None = None
    try:
        config_fd = _open_config_directory(paths.config_dir, create=False)
        file_fd = os.open(_CONFIG_NAME, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=config_fd)
        metadata = os.fstat(file_fd)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            return False
        raw = os.read(file_fd, MAX_CHOOSER_CONFIG_BYTES + 1)
        if len(raw) > MAX_CHOOSER_CONFIG_BYTES:
            return False
        payload = json.loads(raw.decode("utf-8"))
    except FileNotFoundError:
        return config_fd is None or file_fd is None
    except (OSError, UnicodeError, json.JSONDecodeError):
        return False
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if config_fd is not None:
            os.close(config_fd)
    return (
        isinstance(payload, dict)
        and set(payload) == {"schema_version", "login_chooser_enabled"}
        and payload.get("schema_version") == 1
        and type(payload.get("login_chooser_enabled")) is bool
        and payload["login_chooser_enabled"]
    )


def _write_chooser_setting(paths: XDGPaths, enabled: bool) -> None:
    payload = json.dumps(
        {"schema_version": 1, "login_chooser_enabled": enabled},
        separators=(",", ":"),
    ).encode("utf-8") + b"\n"
    config_fd = _open_config_directory(paths.config_dir, create=True)
    temporary = f".config-{secrets.token_hex(16)}"
    file_fd: int | None = None
    try:
        file_fd = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=config_fd,
        )
        os.fchmod(file_fd, 0o600)
        metadata = os.fstat(file_fd)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise OSError("unsafe temporary chooser configuration")
        view = memoryview(payload)
        while view:
            written = os.write(file_fd, view)
            if written == 0:
                raise OSError("short chooser configuration write")
            view = view[written:]
        os.fsync(file_fd)
        os.close(file_fd)
        file_fd = None
        os.replace(
            temporary,
            _CONFIG_NAME,
            src_dir_fd=config_fd,
            dst_dir_fd=config_fd,
        )
        os.fsync(config_fd)
    finally:
        if file_fd is not None:
            os.close(file_fd)
        with suppress(FileNotFoundError):
            os.unlink(temporary, dir_fd=config_fd)
        os.close(config_fd)


def _supported_cinnamon() -> bool:
    return "cinnamon" in os.environ.get("XDG_CURRENT_DESKTOP", "").casefold()


def _acquire_login_lock(paths: XDGPaths) -> tuple[int, int] | None:
    from termrecall.server import TermRecallServer, UnsafeRuntimePath

    runtime_fd = TermRecallServer._open_runtime_directory(paths.runtime_dir)
    lock_fd: int | None = None
    try:
        lock_fd = os.open(
            "login-coordinator.lock",
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
            0o600,
            dir_fd=runtime_fd,
        )
        metadata = os.fstat(lock_fd)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise UnsafeRuntimePath("unsafe login-coordinator.lock")
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(lock_fd)
            os.close(runtime_fd)
            return None
        return runtime_fd, lock_fd
    except BaseException:
        if lock_fd is not None:
            os.close(lock_fd)
        os.close(runtime_fd)
        raise


async def run_login_coordinator(
    paths: XDGPaths,
    stop: asyncio.Event,
    server_factory: Callable[[], object],
    client_factory: Callable[[], ServiceClient],
    chooser: Callable[[RestoreListResponse], Awaitable[None]],
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> int:
    if not _supported_cinnamon():
        return EXIT_OK
    held = _acquire_login_lock(paths)
    if held is None:
        return EXIT_OK
    runtime_fd, login_lock_fd = held
    server: object | None = None
    service_task: asyncio.Task[object] | None = None
    chooser_task: asyncio.Task[None] | None = None
    result = EXIT_OK
    try:
        server = server_factory()
        await server.start()  # type: ignore[attr-defined]
        service_task = asyncio.create_task(server.serve(stop))  # type: ignore[attr-defined]
        client = client_factory()
        response: object | None = None
        for poll in range(50):
            if service_task.done():
                service_task.result()
                raise RuntimeError("service stopped before readiness")
            response = await asyncio.to_thread(client.request, StatusRequest())
            if isinstance(response, StatusResponse) and response.ready is True:
                break
            if poll < 49:
                await sleep(0.1)
        else:
            return EXIT_FAILURE
        listed = await asyncio.to_thread(_fetch_workspace, client)
        if (
            login_chooser_enabled(paths)
            and isinstance(listed, RestoreListResponse)
            and listed.workspace_id is not None
        ):
            chooser_task = asyncio.create_task(chooser(listed))
            chooser_task.add_done_callback(lambda task: task.exception() if not task.cancelled() else None)
        stop_task = asyncio.create_task(stop.wait())
        done, pending = await asyncio.wait(
            {stop_task, service_task}, return_when=asyncio.FIRST_COMPLETED
        )
        for task in pending:
            if task is stop_task:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        if service_task in done and not stop.is_set():
            service_task.result()
            result = EXIT_FAILURE
    except asyncio.CancelledError:
        stop.set()
        raise
    except Exception:
        result = EXIT_FAILURE
    finally:
        stop.set()
        if chooser_task is not None and not chooser_task.done():
            chooser_task.cancel()
            with suppress(asyncio.CancelledError):
                await chooser_task
        if service_task is not None:
            try:
                await asyncio.wait_for(asyncio.shield(service_task), timeout=1.0)
            except asyncio.TimeoutError:
                service_task.cancel()
                await asyncio.gather(service_task, return_exceptions=True)
            except Exception:
                result = EXIT_FAILURE
        if server is not None:
            try:
                await server.close()  # type: ignore[attr-defined]
            except Exception:
                result = EXIT_FAILURE
        fcntl.flock(login_lock_fd, fcntl.LOCK_UN)
        os.close(login_lock_fd)
        os.close(runtime_fd)
    return result


def _production_server(paths: XDGPaths, *, state_root: Path | None = None) -> object:
    from termrecall.adapters.registry import create_adapter, detect_adapter
    from termrecall.checkpoint import CheckpointManager
    from termrecall.lifecycle_integrations import capture_settings
    from termrecall.model import Snapshot
    from termrecall.processes import discover_terminal_shells
    from termrecall.server import TermRecallServer
    from termrecall.state import EngineState
    from termrecall.store import SnapshotStore

    if state_root is None:
        home = Path.home().absolute()
        state = paths.state_dir.absolute()
        try:
            state.relative_to(home)
        except ValueError:
            boundary = state.parent
            while not boundary.exists() and boundary != boundary.parent:
                boundary = boundary.parent
        else:
            boundary = home
    else:
        boundary = Path(state_root)
    store = SnapshotStore(
        paths.state_dir,
        create_parents=True,
        root_boundary=boundary,
    )
    snapshot = store.load_latest() or Snapshot(1, 0, time.time(), ())
    state = EngineState(snapshot, {}, snapshot.generation)
    checkpoints = CheckpointManager(
        store, lambda: server.state.snapshot, time.monotonic, asyncio.sleep,
        durable_generation=snapshot.generation,
    )
    def discover(uid: int, boot_id: str):
        bash_enabled, layout_enabled = capture_settings()
        if not bash_enabled:
            return ()
        return discover_terminal_shells(
            uid, boot_id, runtime_dir=paths.runtime_dir, layout_enabled=layout_enabled,
        )

    server = TermRecallServer(
        paths.runtime_dir / "service.sock",
        os.getuid(),
        state,
        checkpoints,
        store,
        adapter=create_adapter(detect_adapter(shutil.which) or "gnome-terminal", shutil.which),
        restore_adapter_factory=lambda name: create_adapter(name, shutil.which),
        discover_shells=discover,
    )
    return server


async def _production_chooser(response: RestoreListResponse) -> None:
    del response
    if os.environ.get("TERMRECALL_LOGIN_GUI") == "1":
        try:
            graphical = await asyncio.create_subprocess_exec(
                sys.executable, "-m", "termrecall", "gui", "--workspace",
            )
            try:
                if await graphical.wait() == EXIT_OK:
                    return
            except asyncio.CancelledError:
                with suppress(ProcessLookupError):
                    graphical.terminate()
                await graphical.wait()
                raise
        except OSError:
            pass
    executable = shutil.which("gnome-terminal")
    if executable is None:
        return
    activation = shutil.which("gdbus")
    if activation is not None:
        # A cold graphical login can take longer than GNOME's first client
        # activation call. Wait for the service before requesting one window.
        with suppress(OSError):
            readiness = await asyncio.create_subprocess_exec(
                activation, "wait", "--session", "--activate=org.gnome.Terminal",
                "--timeout=45", "org.gnome.Terminal",
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                await readiness.wait()
            except asyncio.CancelledError:
                with suppress(ProcessLookupError):
                    readiness.terminate()
                await readiness.wait()
                raise
    process = await asyncio.create_subprocess_exec(
        executable,
        "--title",
        "TermRecall · Restore workspace",
        "--",
        sys.executable,
        "-m",
        "termrecall",
        "restore",
    )
    await process.wait()


def _print_gui_launcher(stdout: TextIO, stderr: TextIO) -> int:
    installed = Path.home() / ".local/bin/termrecall"
    executable = str(installed) if installed.is_file() else shutil.which("termrecall")
    arguments = "gui" if executable else "-m termrecall gui"
    executable = executable or sys.executable
    if not Path(executable).is_absolute() or "=" in executable or any(
        char in executable for char in "\n\r\t\0"
    ):
        print("Cannot represent the executable path in a desktop launcher.", file=stderr)
        return EXIT_FAILURE
    # Desktop values are unescaped before the Exec command is parsed.
    quoted = "".join("\\" + char if char in '\\"`$' else char for char in executable)
    quoted = quoted.replace("\\", "\\\\").replace("%", "%%")
    print(
        "[Desktop Entry]\nType=Application\nName=TermRecall\n"
        "Comment=Find and restore terminal workspaces\nIcon=utilities-terminal\n"
        f'Exec="{quoted}" {arguments}\nTerminal=false\nCategories=Utility;',
        file=stdout,
    )
    return EXIT_OK


def _run_login_command(paths: XDGPaths) -> int:
    async def coordinate() -> int:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        installed: list[signal.Signals] = []
        for signum in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(signum, stop.set)
            except (NotImplementedError, RuntimeError):
                continue
            installed.append(signum)
        try:
            return await run_login_coordinator(
                paths,
                stop,
                lambda: _production_server(paths),
                lambda: ServiceClient(paths.runtime_dir / "service.sock"),
                _production_chooser,
            )
        finally:
            for signum in installed:
                loop.remove_signal_handler(signum)

    return asyncio.run(coordinate())


def _doctor(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    from termrecall.adapters.registry import create_adapter, detect_adapter
    from termrecall.doctor import cleanup_stale_socket, run_doctor

    runtime_error = None
    try:
        paths = _paths()
    except ValueError as exc:
        if args.cleanup_stale_socket:
            raise
        runtime_error = str(exc)
        home = Path.home()
        paths = XDGPaths(
            Path("/nonexistent-runtime-dir/termrecall"),
            Path(os.environ.get("XDG_STATE_HOME", home / ".local/state")) / "termrecall",
            Path(os.environ.get("XDG_CONFIG_HOME", home / ".config")) / "termrecall",
        )
    if args.cleanup_stale_socket:
        try:
            identity = cleanup_stale_socket(paths)
        except RuntimeError as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_FAILURE
        print(f"removed verified stale socket inode {identity[0]}:{identity[1]}", file=stdout)
        return EXIT_OK
    adapter = create_adapter(detect_adapter(shutil.which) or "gnome-terminal", shutil.which)
    diagnostics = run_doctor(paths, adapter, runtime_error=runtime_error)
    for diagnostic in diagnostics:
        print(f"[{diagnostic.status.upper()}] {diagnostic.name}: {diagnostic.message}", file=stdout)
        if diagnostic.remedy:
            print(f"  remedy: {diagnostic.remedy}", file=stdout)
    if any(item.status == "error" for item in diagnostics):
        return EXIT_FAILURE
    if any(item.status == "warning" for item in diagnostics):
        return EXIT_WARNING
    return EXIT_OK


def run(argv: Sequence[str], stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    parser = build_parser()
    try:
        with redirect_stderr(stderr):
            args = parser.parse_args(tuple(argv))
    except SystemExit as exc:
        return int(exc.code)
    if args.command == "doctor":
        try:
            return _doctor(args, stdout, stderr)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_FAILURE
    if args.command == "chooser":
        try:
            _write_chooser_setting(_paths(), args.setting == "enable")
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_FAILURE
        return EXIT_OK
    if args.command == "setup":
        from termrecall.installer import run_integration_setup
        from termrecall.installer_contract import DesiredState, IntegrationSetupRequest

        request = IntegrationSetupRequest(
            dry_run=args.dry_run,
            bash=DesiredState(args.bash),
            autostart=DesiredState(args.autostart),
            chooser=DesiredState(args.chooser),
            layout=DesiredState(args.layout),
        )
        return run_integration_setup(request, stdout, stderr)
    if args.command == "autostart":
        from termrecall.installer import run_autostart

        return run_autostart(args.setting, stdout, stderr)
    if args.command == "uninstall":
        from termrecall.installer import run_uninstall

        return run_uninstall(args, stdin, stdout, stderr)
    if args.command == "login-coordinator":
        try:
            return _run_login_command(_paths())
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=stderr)
            return EXIT_FAILURE
    if args.command == "sessions":
        return _sessions(args, stdin, stdout, stderr)
    if args.command == "gui":
        if args.print_launcher:
            return _print_gui_launcher(stdout, stderr)
        from termrecall.gui import run_gui

        return run_gui(workspace_first=args.workspace)
    if args.command == "pi-extension-path":
        from termrecall.pi_capture import extension_path

        print(extension_path(), file=stdout)
        return EXIT_OK
    if args.command in {"kitty-watcher-path", "gtk-layout-path"}:
        from termrecall.lifecycle_integrations import stable_installed_path

        resource = "data/kitty/watcher.py" if args.command == "kitty-watcher-path" else "libexec/termrecall-vte-layout.so"
        print(stable_installed_path(Path(__file__).resolve().parent / resource), file=stdout)
        return EXIT_OK
    if args.command == "codex-hook-command":
        from termrecall.codex_capture import hook_command

        print(hook_command(), file=stdout)
        return EXIT_OK
    if args.command == "restore":
        if args.backend == "timestamp":
            return _restore_from_timestamp(args, stdin, stdout, stderr)
        if tuple(argv) == ("restore",):
            try:
                return _bare_restore(args, stdin, stdout, stderr)
            except KeyboardInterrupt:
                print("restore cancelled; no command was approved", file=stderr)
                return EXIT_REFUSED
    try:
        client = _service_client()
    except (OSError, ValueError) as exc:
        if args.command == "restore" and args.backend == "auto":
            return _restore_from_timestamp(args, stdin, stdout, stderr)
        print(f"error: {exc}", file=stderr)
        print(_SERVICE_HINT, file=stderr)
        return EXIT_FAILURE
    if args.command == "status":
        return _status(client, stdout, stderr)
    if args.command == "snapshot":
        return _snapshot(client, stdout, stderr)
    if args.command == "list":
        response = _list_response(client, stdout, stderr, display=True)
        if response is None:
            return EXIT_FAILURE
        return EXIT_WARNING if response.workspace_id is None or response.diagnostics else EXIT_OK
    if args.command == "restore":
        return _restore(args, client, stdin, stdout, stderr)
    if args.command == "discard":
        return _discard(args, client, stdin, stdout, stderr)
    return EXIT_FAILURE


def main() -> None:
    try:
        status = run(sys.argv[1:], sys.stdin, sys.stdout, sys.stderr)
        sys.stdout.flush()
    except BrokenPipeError:
        # The reader went away (e.g. ``| head``).  Point stdout at /dev/null so
        # the interpreter's final flush cannot raise again, and exit quietly.
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        status = 128 + signal.SIGPIPE
    raise SystemExit(status)

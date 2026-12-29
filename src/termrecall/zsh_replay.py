# SPDX-License-Identifier: GPL-3.0-or-later
"""Supervise an already approved Zsh replay in its terminal."""

from __future__ import annotations

import argparse
import os
import shlex
import signal
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

from termrecall.adapters.base import _native_agent
from termrecall.bridge import Bridge
from termrecall.model import MAX_ARGV_ITEMS, MAX_COMMAND_CHARS, ProcessIdentity
from termrecall.paths import read_boot_id, resolve_paths
from termrecall.processes import read_process_start_time
from termrecall.protocol import EventType, LocalEvent
from termrecall.tabmeta import sanitize_profile, sanitize_title

_CAPTURE_ENV = (
    "TERMRECALL_BRIDGE_FD", "TERMRECALL_BRIDGE_PID", "TERMRECALL_SHELL_ID",
    "TERMRECALL_COMMAND_SEQUENCE", "TERMRECALL_ACTIVE_COMMAND",
)
_RESTORE_ENV = ("TERMRECALL_RESTORE_TITLE", "TERMRECALL_RESTORE_PROFILE")


def _capture(adapter: str, cwd: str) -> Bridge | None:
    try:
        override = os.environ.get("TERMRECALL_SOCKET")
        socket_path = Path(override) if override else (
            resolve_paths(os.environ, os.getuid(), Path.home()).runtime_dir / "service.sock"
        )
        if not socket_path.is_absolute():
            return None
        pid = os.getpid()
        identity = ProcessIdentity(read_boot_id(), pid, read_process_start_time(pid))
    except (OSError, ValueError, NotImplementedError):
        return None
    bridge = Bridge(socket_path, uuid4().hex, identity, adapter, "zsh")
    if not bridge.process_event(LocalEvent(EventType.PROMPT_READY, bridge.shell_id, cwd=cwd)):
        bridge.close()
        return None
    title = sanitize_title(os.environ.get("TERMRECALL_RESTORE_TITLE"))
    profile = sanitize_profile(os.environ.get("TERMRECALL_RESTORE_PROFILE"))
    if title or profile:
        bridge.process_event(LocalEvent(EventType.TAB_META, bridge.shell_id, title=title, profile=profile))
    return bridge


def _start_command(bridge: Bridge, command: tuple[str, ...], tool: str) -> bool:
    text = tool or shlex.join(command)
    if len(text) > MAX_COMMAND_CHARS:
        return False
    words = command if not tool and len(command) <= MAX_ARGV_ITEMS else None
    return bridge.process_event(LocalEvent(
        EventType.COMMAND_STARTED, bridge.shell_id, command_sequence=1, command=text, argv=words,
    ))


def _ignore_interrupt(_signum: int, _frame: object) -> None:
    # The foreground child receives Ctrl-C through the terminal. Keep the
    # supervisor running so it can finish capture and start the next prompt.
    pass


def _run(shell: str, cwd: str, command: tuple[str, ...], adapter: str) -> int:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("termrecall: refusing to replay without an interactive terminal", file=sys.stderr)
        return 2
    try:
        os.chdir(cwd)
        actual_cwd = os.getcwd()
    except OSError as exc:
        print(f"termrecall: recorded directory unavailable ({exc.strerror})", file=sys.stderr)
        return 2
    shell_env = {key: value for key, value in os.environ.items() if key not in _CAPTURE_ENV}
    shell_env["PWD"] = actual_cwd
    child_env = {key: value for key, value in shell_env.items() if key not in _RESTORE_ENV}
    bridge = _capture(adapter, actual_cwd)
    tool = _native_agent(command)
    captured = False
    status = 127
    restore_sigint = signal.signal(signal.SIGINT, _ignore_interrupt)
    try:
        if bridge is not None:
            captured = _start_command(bridge, command, tool)
            if captured and tool:
                child_env.update(TERMRECALL_SHELL_ID=bridge.shell_id, TERMRECALL_ACTIVE_COMMAND="1")
        try:
            code = subprocess.run(command, env=child_env, check=False).returncode
            status = code if code >= 0 else 128 - code
        except OSError as exc:
            print(f"termrecall: could not start the reviewed command ({exc.strerror})", file=sys.stderr)
    finally:
        if bridge is not None:
            try:
                if captured:
                    bridge.process_event(LocalEvent(
                        EventType.COMMAND_FINISHED, bridge.shell_id, command_sequence=1, exit_status=status,
                    ))
                bridge.process_event(LocalEvent(EventType.EXPLICIT_EXIT, bridge.shell_id))
            finally:
                bridge.close()
        signal.signal(signal.SIGINT, restore_sigint)
    if status:
        print(f"termrecall: command exited with status {status}", file=sys.stderr)
    os.execve(shell, (shell, "-i"), shell_env)


def main() -> int:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--prefixed", action="store_true")
    parser.add_argument("adapter", choices=("gnome-terminal", "kitty"))
    parser.add_argument("shell")
    parser.add_argument("cwd")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    words = args.command
    if args.prefixed:
        if not all(word.startswith("x") for word in words):
            parser.error("invalid Kitty replay arguments")
        words = [word[1:] for word in words]
    if not words or not words[0] or not os.path.isabs(args.shell) or not os.path.isabs(args.cwd):
        parser.error("fixed shell, working directory and executable are required")
    return _run(args.shell, args.cwd, tuple(words), args.adapter)


if __name__ == "__main__":
    raise SystemExit(main())

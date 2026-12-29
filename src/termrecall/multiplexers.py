# SPDX-License-Identifier: GPL-3.0-or-later

"""Inspect, attach, snapshot, and recreate tmux sessions without running pane commands."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from termrecall.lifecycle_fs import _open_dir_chain, _validate_parent_fd, atomic_write, ensure_parent_directory

_SESSION_ID = re.compile(r"\$[0-9]{1,10}")
_SERVER_IDENTITY = re.compile(r"[0-9]{1,20}:[0-9]{1,20}:[0-9]{1,20}")
_IDENTITY_FORMAT = "#{pid}:#{start_time}:#{session_created}"
_MAX_NAME_CHARS = 128
_MAX_PANES = 512
_MAX_LAYOUT_BYTES = 262_144


@dataclass(frozen=True, slots=True)
class TmuxAttachTarget:
    socket: str
    session_id: str
    identity: str


@dataclass(frozen=True, slots=True)
class TmuxPane:
    session: str
    window_index: int
    window_name: str
    pane_index: int
    cwd: str


@dataclass(frozen=True, slots=True)
class TmuxRecreatePlan:
    argvs: tuple[tuple[str, ...], ...]
    skipped: tuple[str, ...]


def _valid_name(name: object) -> bool:
    return (
        isinstance(name, str)
        and 0 < len(name) <= _MAX_NAME_CHARS
        and not name.startswith("-")
        and name.isprintable()
    )


def _valid_session_name(name: object) -> bool:
    # tmux treats ':' and '.' as target delimiters so they cannot round-trip.
    return _valid_name(name) and ":" not in name and "." not in name  # type: ignore[operator]


def _validate_socket_path(socket: str) -> str:
    if (
        not os.path.isabs(socket)
        or os.path.normpath(socket) != socket
        or any(ord(char) < 32 or ord(char) == 127 for char in socket)
    ):
        raise ValueError("Use an absolute, normalized tmux socket path")
    executable = shutil.which("tmux")
    if executable is None:
        raise RuntimeError("tmux is unavailable")
    return executable


def _socket_identity(socket: str) -> str:
    info = os.lstat(socket)
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
        raise ValueError("Expected a tmux socket owned by the current user")
    return f"{info.st_dev}:{info.st_ino}"


def _tmux_command(socket: str, session_id: str) -> list[str]:
    executable = _validate_socket_path(socket)
    if not _SESSION_ID.fullmatch(session_id):
        raise ValueError("Use a tmux session ID such as '$1'")
    return [executable, "-N", "-S", socket]


def _inspect(command: list[str], socket: str, session_id: str) -> TmuxAttachTarget:
    before = _socket_identity(socket)
    try:
        result = subprocess.run(
            [*command, "display-message", "-p", "-t", session_id,
             f"#{{session_id}}:{_IDENTITY_FORMAT}"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            errors="replace", timeout=5,
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("tmux did not answer the identity probe") from error
    resolved_id, _, server_identity = result.stdout.rstrip("\n").partition(":")
    if (
        result.returncode
        or resolved_id != session_id
        or not _SERVER_IDENTITY.fullmatch(server_identity)
        or _socket_identity(socket) != before
    ):
        raise RuntimeError("The exact tmux session could not be verified")
    return TmuxAttachTarget(socket, session_id, f"{before}:{server_identity}")


def inspect_tmux_session(socket: str, session_id: str) -> TmuxAttachTarget:
    """Return the socket, exact session ID and identity for explicit review."""
    return _inspect(_tmux_command(socket, session_id), socket, session_id)


def attach_tmux_session(target: TmuxAttachTarget) -> int:
    """Recheck the reviewed target and attach on the caller's terminal."""
    command = _tmux_command(target.socket, target.session_id)
    current = _inspect(command, target.socket, target.session_id)
    if current != target:
        raise RuntimeError("The reviewed tmux session has changed")

    # Evaluate identity and attach on the same server connection. The fixed
    # failure branch raises a tmux command error without starting a shell.
    _, _, server_identity = current.identity.split(":", 2)
    expected = f"{current.session_id}:{server_identity}"
    condition = f"#{{==:#{{session_id}}:{_IDENTITY_FORMAT},{expected}}}"
    return subprocess.run(
        [*command, "if-shell", "-F", "-t", current.session_id, condition,
         f"attach-session -t '{current.session_id}'",
         "show-options -v termrecall-refused-session-identity"],
    ).returncode


def _query_pane_lines(executable: str, socket: str, fmt: str) -> list[str]:
    try:
        result = subprocess.run(
            [executable, "-N", "-S", socket, "list-panes", "-a", "-F", fmt],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            errors="replace", timeout=5,
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("tmux did not answer the pane listing probe") from error
    if result.returncode != 0:
        raise RuntimeError("Could not verify live tmux panes")
    return result.stdout.splitlines()


def list_tmux_panes(socket: str) -> tuple[TmuxPane, ...]:
    """List live tmux sessions, windows, panes, and current working directories."""
    executable = _validate_socket_path(socket)
    before = _socket_identity(socket)
    meta_lines = _query_pane_lines(executable, socket, "#{pane_id} #{window_index} #{pane_index} #{session_name}")
    name_lines = _query_pane_lines(executable, socket, "#{pane_id} #{window_name}")
    cwd_lines = _query_pane_lines(executable, socket, "#{pane_id} #{pane_current_path}")
    if _socket_identity(socket) != before:
        raise RuntimeError("Could not verify live tmux panes")
    if len(meta_lines) > _MAX_PANES:
        raise ValueError("tmux layout exceeds the pane limit")

    names: dict[str, str] = {}
    for line in name_lines:
        pane_id, sep, value = line.partition(" ")
        if sep and pane_id.startswith("%"):
            names[pane_id] = value
    cwds: dict[str, str] = {}
    for line in cwd_lines:
        pane_id, sep, value = line.partition(" ")
        if sep and pane_id.startswith("%"):
            cwds[pane_id] = value

    panes: list[TmuxPane] = []
    for line in meta_lines:
        parts = line.split(" ", 3)
        if len(parts) != 4:
            continue
        pane_id, raw_window, raw_pane, session = parts
        if pane_id not in names or pane_id not in cwds:
            continue
        window_name = names[pane_id]
        cwd = cwds[pane_id]
        if not _valid_session_name(session) or not _valid_name(window_name):
            continue
        try:
            window_index, pane_index = int(raw_window), int(raw_pane)
        except ValueError:
            continue
        if window_index < 0 or pane_index < 0 or not os.path.isabs(cwd):
            continue
        panes.append(TmuxPane(session, window_index, window_name, pane_index, cwd))
    return tuple(sorted(panes, key=lambda pane: (pane.session, pane.window_index, pane.pane_index)))


def save_tmux_layout(socket: str, path: Path) -> tuple[TmuxPane, ...]:
    """Persist live tmux pane structure (no commands) in a private mode-0600 file."""
    target = Path(path)
    if not target.is_absolute():
        raise ValueError("Use an absolute path for the tmux layout snapshot")
    panes = list_tmux_panes(socket)
    payload = {
        "version": 1,
        "panes": [
            {
                "session": pane.session,
                "window_index": pane.window_index,
                "window_name": pane.window_name,
                "pane_index": pane.pane_index,
                "cwd": pane.cwd,
            }
            for pane in panes
        ],
    }
    raw = json.dumps(payload, ensure_ascii=True, indent=2).encode("ascii") + b"\n"
    if len(raw) > _MAX_LAYOUT_BYTES:
        raise ValueError("tmux layout snapshot exceeds its size limit")
    uid = os.getuid()
    ensure_parent_directory(target, uid, durable=True)
    atomic_write(target, raw, 0o600, uid)
    return panes


def load_tmux_layout(path: Path) -> tuple[TmuxPane, ...]:
    """Load and strictly validate a private mode-0600 tmux layout snapshot."""
    target = Path(path)
    if not target.is_absolute():
        raise ValueError("Use an absolute path for the tmux layout snapshot")
    uid = os.getuid()
    directory, _ = _open_dir_chain(target.parent)
    try:
        _validate_parent_fd(directory, uid)
        fd = os.open(target.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError("tmux layout file must be a private owned regular file")
        raw = stream.read(_MAX_LAYOUT_BYTES + 1)
    if len(raw) > _MAX_LAYOUT_BYTES:
        raise ValueError("tmux layout snapshot exceeds its size limit")
    try:
        payload = json.loads(raw)
        if (
            not isinstance(payload, dict)
            or set(payload) != {"version", "panes"}
            or type(payload["version"]) is not int
            or payload["version"] != 1
            or not isinstance(payload["panes"], list)
            or len(payload["panes"]) > _MAX_PANES
        ):
            raise ValueError
        panes: list[TmuxPane] = []
        for entry in payload["panes"]:
            if not isinstance(entry, dict) or set(entry) != {
                "session", "window_index", "window_name", "pane_index", "cwd",
            }:
                raise ValueError
            if (
                not _valid_session_name(entry["session"])
                or not _valid_name(entry["window_name"])
                or type(entry["window_index"]) is not int
                or entry["window_index"] < 0
                or type(entry["pane_index"]) is not int
                or entry["pane_index"] < 0
                or not isinstance(entry["cwd"], str)
                or not os.path.isabs(entry["cwd"])
                or any(ord(char) < 32 or ord(char) == 127 for char in entry["cwd"])
            ):
                raise ValueError
            panes.append(TmuxPane(
                entry["session"], entry["window_index"], entry["window_name"],
                entry["pane_index"], entry["cwd"],
            ))
        return tuple(sorted(panes, key=lambda pane: (pane.session, pane.window_index, pane.pane_index)))
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid or unsupported tmux layout snapshot") from exc


def _live_session_names(executable: str, socket: str) -> set[str]:
    try:
        _socket_identity(socket)
    except FileNotFoundError:
        return set()
    for attempt in range(2):
        try:
            result = subprocess.run(
                [executable, "-N", "-S", socket, "list-sessions", "-F", "#{session_name}"],
                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                errors="replace", timeout=5,
            )
        except subprocess.TimeoutExpired as error:
            raise RuntimeError("tmux did not answer the session listing probe") from error
        if result.returncode == 0:
            return {line for line in result.stdout.splitlines() if _valid_session_name(line)}
        # Stale socket with no listening server yields "no server running" / "error connecting".
        stderr = (result.stderr or "").casefold()
        if "no server running" in stderr or "connection refused" in stderr:
            return set()
        if attempt == 0 and stderr.strip() == "server exited unexpectedly":
            # A client can connect to the old server while it is shutting down.
            # Re-probe with -N and require an authoritative answer before creating anything.
            time.sleep(0.05)
            continue
        break
    raise RuntimeError("Could not inspect existing tmux sessions")


def plan_tmux_recreate(socket: str, panes: Sequence[TmuxPane]) -> TmuxRecreatePlan:
    """Build plain-shell tmux creation commands, skipping live sessions and missing directories."""
    executable = _validate_socket_path(socket)
    live = _live_session_names(executable, socket)
    argvs: list[tuple[str, ...]] = []
    skipped: list[str] = []
    seen_sessions: set[str] = set()
    seen_windows: set[tuple[str, int]] = set()
    skipped_sessions: set[str] = set()

    for pane in sorted(panes, key=lambda item: (item.session, item.window_index, item.pane_index)):
        if not _valid_session_name(pane.session) or not _valid_name(pane.window_name):
            skipped.append(f"invalid name in session {pane.session!r}")
            continue
        if pane.session in live:
            if pane.session not in skipped_sessions:
                skipped.append(f"session {pane.session!r} already exists")
                skipped_sessions.add(pane.session)
            continue
        if not os.path.isabs(pane.cwd) or not os.path.isdir(pane.cwd):
            skipped.append(f"{pane.session}:{pane.window_index}.{pane.pane_index} missing directory {pane.cwd}")
            continue
        target = f"={pane.session}:"
        if pane.session not in seen_sessions:
            # Omit -N only on new-session so tmux starts the server when none is running.
            argvs.append((executable, "-S", socket, "new-session", "-d",
                          "-s", pane.session, "-n", pane.window_name, "-c", pane.cwd))
            seen_sessions.add(pane.session)
            seen_windows.add((pane.session, pane.window_index))
        elif (pane.session, pane.window_index) not in seen_windows:
            argvs.append((executable, "-N", "-S", socket, "new-window", "-t", target,
                          "-n", pane.window_name, "-c", pane.cwd))
            seen_windows.add((pane.session, pane.window_index))
        else:
            argvs.append((executable, "-N", "-S", socket, "split-window", "-t", target, "-c", pane.cwd))
    return TmuxRecreatePlan(tuple(argvs), tuple(skipped))


def recreate_tmux_sessions(socket: str, panes: Sequence[TmuxPane]) -> int:
    """Recreate missing tmux sessions as plain shells; stop at the first error."""
    plan = plan_tmux_recreate(socket, panes)
    executed = 0
    for argv in plan.argvs:
        result = subprocess.run(
            argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            errors="replace", timeout=5,
        )
        if result.returncode != 0:
            raise RuntimeError(f"tmux command failed: {(result.stderr or '').strip() or result.returncode}")
        executed += 1
    return executed

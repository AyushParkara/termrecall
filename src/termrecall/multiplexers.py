# SPDX-License-Identifier: GPL-3.0-or-later

"""Inspect and attach to an explicitly selected surviving tmux session."""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from dataclasses import dataclass

_SESSION_ID = re.compile(r"\$[0-9]{1,10}")
_SERVER_IDENTITY = re.compile(r"[0-9]{1,20}:[0-9]{1,20}:[0-9]{1,20}")
_IDENTITY_FORMAT = "#{pid}:#{start_time}:#{session_created}"


@dataclass(frozen=True, slots=True)
class TmuxAttachTarget:
    socket: str
    session_id: str
    identity: str


def _socket_identity(socket: str) -> str:
    info = os.lstat(socket)
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
        raise ValueError("Expected a tmux socket owned by the current user")
    return f"{info.st_dev}:{info.st_ino}"


def _tmux_command(socket: str, session_id: str) -> list[str]:
    if (
        not os.path.isabs(socket)
        or os.path.normpath(socket) != socket
        or any(ord(char) < 32 or ord(char) == 127 for char in socket)
    ):
        raise ValueError("Use an absolute, normalized tmux socket path")
    if not _SESSION_ID.fullmatch(session_id):
        raise ValueError("Use a tmux session ID such as '$1'")
    executable = shutil.which("tmux")
    if executable is None:
        raise RuntimeError("tmux is unavailable")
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

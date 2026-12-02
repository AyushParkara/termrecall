# SPDX-License-Identifier: GPL-3.0-or-later
"""Resolve a captured Codex thread using only its native rollout header."""
import json
import os
import shlex
import stat
import sys
from collections.abc import Mapping
from pathlib import Path

from termrecall.lifecycle_integrations import stable_installed_path
from termrecall.model import CodexBinding
from termrecall.sessions import discovery_env

# A rollout header embeds Codex's base instructions and is ~25 KB in 0.172.0.
_HEADER_LIMIT = 262_144


def codex_sessions_root(home: Path, env: Mapping[str, str] | None = None) -> Path:
    """The active-thread store; archived threads need `codex unarchive` first."""
    configured = discovery_env(home, env).get("CODEX_HOME")
    return (Path(configured) if configured else home / ".codex") / "sessions"


def codex_file_matches(file: Path, session_id: str) -> bool:
    """Verify the native header before handing an existing thread to Codex."""
    try:
        if file.resolve(strict=True) != file or not file.name.endswith(f"-{session_id}.jsonl"):
            return False
        fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return False
            line = stream.readline(_HEADER_LIMIT + 1)
        if len(line) > _HEADER_LIMIT:
            return False
        header = json.loads(line)
        payload = header["payload"]
        if (not isinstance(header, dict) or header.get("type") != "session_meta"
                or not isinstance(payload, dict) or payload.get("id") != session_id):
            return False
        cwd = Path(payload["cwd"])
        if not cwd.is_absolute() or not cwd.is_dir():
            return False
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        return False
    return True


def resolve_bound_codex(binding: CodexBinding | None, home: Path,
                        env: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """Return the native argv for a verified thread, or nothing."""
    if binding is None:
        return ()
    try:
        root = codex_sessions_root(home, env).resolve(strict=True)
    except (OSError, RuntimeError):
        return ()
    file = Path(binding.session_file)
    if not file.is_relative_to(root) or not codex_file_matches(file, binding.session_id):
        return ()
    argv = ("codex", "resume", binding.session_id)
    configured = discovery_env(home, env).get("CODEX_HOME")
    # A relocated store must reach the reopened tab, whose environment may differ.
    return ("env", f"CODEX_HOME={configured}", *argv) if configured else argv


def hook_path() -> Path:
    """The opt-in SessionStart reporter installed with this copy of TermRecall."""
    return Path(__file__).resolve().parent / "data" / "codex" / "termrecall_hook.py"


def hook_command() -> str:
    """The exact shell command to register as a Codex SessionStart hook."""
    executable = stable_installed_path(Path(sys.executable))
    return shlex.join((str(executable), str(stable_installed_path(hook_path()))))

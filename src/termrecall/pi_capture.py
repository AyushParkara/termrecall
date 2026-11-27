# SPDX-License-Identifier: GPL-3.0-or-later
"""Resolve a captured Pi session using only its native header."""
import json
import os
import stat
from pathlib import Path

from termrecall.model import PiBinding
from termrecall.sessions import discovery_env, pi_session_roots


def pi_file_matches(file: Path, session_id: str, expected_cwd: Path | None = None) -> bool:
    """Verify the native header before handing an existing file to Pi."""
    try:
        if file.resolve(strict=True) != file:
            return False
        fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return False
            line = stream.readline(16_385)
        if len(line) > 16_384:
            return False
        header = json.loads(line)
        if not isinstance(header, dict) or header.get("type") != "session" or header.get("id") != session_id:
            return False
        cwd = Path(header["cwd"])
        if not cwd.is_absolute() or not cwd.is_dir() or (expected_cwd is not None and cwd != expected_cwd):
            return False
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        return False
    return True


def resolve_bound_pi(binding: PiBinding | None, home: Path) -> tuple[str, ...]:
    if binding is None:
        return ()
    file = Path(binding.session_file)
    roots = pi_session_roots(home, discovery_env(home))
    if not any(file.is_relative_to(root) for _, root in roots) or not pi_file_matches(file, binding.session_id):
        return ()
    return ("pi", "--session", str(file))


def extension_path() -> Path:
    """The opt-in extension installed with this copy of TermRecall."""
    return Path(__file__).resolve().parent / "data" / "pi" / "termrecall.js"

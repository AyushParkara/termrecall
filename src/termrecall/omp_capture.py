# SPDX-License-Identifier: GPL-3.0-or-later
"""Resolve an exact Oh My Pi v3 transcript for an approved restore."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import stat

from termrecall.lifecycle_fs import UnsafeLifecyclePath, _open_dir_chain
from termrecall.model import OmpBinding

_PROFILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_MAX_HEADER = 16_384


def extension_path() -> Path:
    return Path(__file__).resolve().parent / "data" / "pi" / "termrecall-omp.js"


def omp_profile(file: Path, home: Path) -> str:
    parts = file.relative_to(home / ".omp").parts
    if len(parts) == 4 and parts[:2] == ("agent", "sessions"):
        return "default"
    if (len(parts) == 6 and parts[0] == "profiles" and parts[2:4] == ("agent", "sessions")
            and parts[1] != "default" and _PROFILE.fullmatch(parts[1])):
        return parts[1]
    raise ValueError("unsupported OMP transcript path")


@contextmanager
def open_omp_transcript(file: Path, home: Path):
    """Read the header and expose the same owned, non-symlink transcript stream."""
    profile = omp_profile(file, home)
    directory, _ = _open_dir_chain(file.parent)
    try:
        fd = os.open(file.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise ValueError("expected an owned OMP transcript")
        header = _read_header_record(stream)
        title = {}
        # OMP may prepend a single mutable title record before its header.
        if isinstance(header, dict) and header.get("type") == "title":
            title = header
            header = _read_header_record(stream)
        if (not isinstance(header, dict) or header.get("type") != "session"
                or type(header.get("version")) is not int or header["version"] != 3):
            raise ValueError("expected an OMP v3 session header")
        yield profile, header, title, stream


def _read_header_record(stream):
    line = stream.readline(_MAX_HEADER + 1)
    if len(line) > _MAX_HEADER:
        raise ValueError("OMP header record is too large")
    return json.loads(line)


def resolve_bound_omp(binding: OmpBinding | None, home: Path, cwd: Path) -> tuple[str, ...]:
    if binding is None:
        return ()
    file = Path(binding.session_file)
    if file.anchor != "/" or str(file) != binding.session_file:
        return ()
    try:
        with open_omp_transcript(file, home) as (profile, header, _, _):
            if (header.get("id") != binding.session_id or header.get("cwd") != str(cwd)
                    or not cwd.is_absolute() or not cwd.is_dir()):
                return ()
    except (OSError, UnsafeLifecyclePath, ValueError, RuntimeError, TypeError):
        return ()
    return ("omp", "--profile", profile, "--resume", str(file))

# SPDX-License-Identifier: GPL-3.0-or-later
"""Standalone Zsh and Bash capture-hook setup that needs no installer manifest.

``termrecall setup --bash`` and ``termrecall autostart`` are manifest-driven:
they require an ``install.sh`` installation and are Linux/Cinnamon specific.
This module is the portable counterpart used by ``termrecall setup --zsh``
and ``termrecall setup --bash-hook`` (and by ``termrecall uninstall`` for
removal).  It works on macOS and on any system where the shell exists, needs
no ``XDG_RUNTIME_DIR``, no systemd, and no installed manifest.

Every mutation is an explicit user action.  The module writes exactly two
things per shell:

* one private (mode 0600) copy of the packaged hook under the TermRecall
  configuration root, and
* one marked block in the shell's start-up file.

It never edits a file it cannot prove it owns: symlinks, foreign owners,
group- or world-writable directories, installer-managed ``.bashrc`` blocks,
malformed or duplicated markers, and unrelated files at either path are all
refused.  Filesystem access goes through the descriptor-relative
:mod:`termrecall.lifecycle_fs` primitives, so no symlinked path component can
redirect a write or a deletion.
"""

from __future__ import annotations

import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from termrecall.installer_contract import (
    BeforeImage,
    LifecyclePaths,
    ObjectKind,
    resolve_lifecycle_paths,
)
from termrecall.lifecycle_fs import (
    ConcurrentLifecycleChange,
    UnsafeLifecyclePath,
    atomic_write,
    capture_before,
    ensure_parent_directory,
    restore_before,
)
from termrecall.lifecycle_integrations import shell_single_quote

__all__ = [
    "SHELLS",
    "ShellHookError",
    "ShellHookResult",
    "ShellHookStatus",
    "disable",
    "enable",
    "hook_path",
    "resolve_rc_path",
    "status",
]

_PACKAGE_DIR = Path(__file__).resolve().parent
_PRIVATE_MODE = 0o600
_MAX_RC_BYTES = 1_048_576
# The manifest-driven installer owns this block; this module never touches it.
_INSTALLER_BEGIN = b"# >>> termrecall v1 >>>"
_INSTALLER_END = b"# <<< termrecall v1 <<<"


class ShellHookError(RuntimeError):
    """A hook setup request was refused; nothing was changed."""


@dataclass(frozen=True, slots=True)
class _Shell:
    name: str
    packaged: Path
    filename: str
    begin: bytes
    end: bytes


SHELLS: Mapping[str, _Shell] = {
    "zsh": _Shell(
        "zsh",
        _PACKAGE_DIR / "data" / "zsh" / "termrecall.zsh",
        "zsh-integration.zsh",
        b"# >>> termrecall zsh hook >>>",
        b"# <<< termrecall zsh hook <<<",
    ),
    "bash": _Shell(
        "bash",
        _PACKAGE_DIR / "data" / "bash" / "termrecall.bash",
        "bash-integration.bash",
        b"# >>> termrecall bash hook >>>",
        b"# <<< termrecall bash hook <<<",
    ),
}


@dataclass(frozen=True, slots=True)
class ShellHookResult:
    """The outcome of one explicit hook action."""

    shell: str
    action: str
    rc_path: Path
    hook_path: Path
    changed: bool
    messages: tuple[str, ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ShellHookStatus:
    """A read-only view of one shell's hook installation."""

    shell: str
    rc_path: Path
    hook_path: Path
    state: str  # absent | installed | foreign | unsafe
    detail: str


# ---------------------------------------------------------------------------
# resolution helpers
# ---------------------------------------------------------------------------


def _platform() -> str:
    return sys.platform


def _uid(uid: int | None) -> int:
    return os.getuid() if uid is None else uid


def _spec(shell: str) -> _Shell:
    try:
        return SHELLS[shell]
    except (KeyError, TypeError):
        raise ShellHookError(f"unsupported shell: {shell!r}") from None


def _canonical(path: Path, what: str) -> Path:
    text = os.fspath(path)
    if not os.path.isabs(text) or os.path.normpath(text) != text:
        raise ShellHookError(f"{what} must be a canonical absolute path: {text}")
    return Path(text)


def _lifecycle_paths(home: Path, env: Mapping[str, str]) -> LifecyclePaths:
    try:
        return resolve_lifecycle_paths(env, _canonical(Path(home), "home"))
    except ValueError as exc:
        raise ShellHookError(str(exc)) from exc


def hook_path(shell: str, home: Path, env: Mapping[str, str] | None = None) -> Path:
    """Return the private copy of the packaged hook for ``shell``."""
    spec = _spec(shell)
    paths = _lifecycle_paths(home, dict(os.environ if env is None else env))
    return paths.config_root / spec.filename


def resolve_rc_path(
    shell: str,
    home: Path,
    env: Mapping[str, str] | None = None,
    explicit: str | Path | None = None,
) -> Path:
    """Return the start-up file this shell actually reads.

    ``zsh`` honours ``ZDOTDIR``.  ``bash`` on macOS reads a login profile
    rather than ``.bashrc``, because Terminal starts a login shell; an
    existing profile is required there so TermRecall never creates a file
    that would shadow another one.
    """
    _spec(shell)
    environment = dict(os.environ if env is None else env)
    if explicit is not None:
        return _canonical(Path(explicit), "--rc")
    root = _canonical(Path(home), "home")
    if shell == "zsh":
        zdotdir = environment.get("ZDOTDIR")
        if zdotdir:
            if not os.path.isabs(zdotdir):
                raise ShellHookError("ZDOTDIR must be an absolute path")
            return Path(os.path.normpath(zdotdir)) / ".zshrc"
        return root / ".zshrc"
    if _platform() == "darwin":
        for name in (".bash_profile", ".bash_login", ".profile"):
            candidate = root / name
            if os.path.lexists(candidate):
                return candidate
        raise ShellHookError(
            f"no Bash login profile was found in {root}; create ~/.bash_profile "
            "or pass --rc with the file your login shell reads"
        )
    return root / ".bashrc"


def _packaged(spec: _Shell) -> bytes:
    try:
        return spec.packaged.read_bytes()
    except OSError as exc:
        raise ShellHookError(f"the packaged {spec.name} hook is unreadable at {spec.packaged}") from exc


def _block(spec: _Shell, hook: Path) -> bytes:
    quoted = shell_single_quote(hook)
    source = b"[ -f " + quoted + b" ] && . " + quoted
    return spec.begin + b"\n" + source + b"\n" + spec.end + b"\n"


# ---------------------------------------------------------------------------
# pure rc transform
# ---------------------------------------------------------------------------


def _owned_region(raw: bytes, spec: _Shell) -> tuple[int, int] | None:
    """Return the byte span of one well-formed owned block, else ``None``."""
    begin_line = spec.begin + b"\n"
    end_line = spec.end + b"\n"
    begin_lines = raw.count(begin_line)
    end_lines = raw.count(end_line)
    if raw.count(spec.begin) != begin_lines or raw.count(spec.end) != end_lines:
        return None  # a marker without its own line: handwritten or truncated
    if begin_lines != 1 or end_lines != 1:
        return None
    start = raw.index(begin_line)
    end_index = raw.index(end_line)
    if end_index < start:
        return None
    body = raw[start + len(begin_line):end_index]
    if not body.endswith(b"\n") or body.count(b"\n") != 1:
        return None
    line = body[:-1]
    if not line.startswith(b"[ -f '") or not line.endswith(b"'"):
        return None
    if b" ] && . '" not in line:
        return None
    return start, end_index + len(end_line)


def _transform(raw: bytes, spec: _Shell, block: bytes, *, enable: bool) -> bytes:
    region = _owned_region(raw, spec)
    if region is None:
        if spec.begin in raw or spec.end in raw:
            raise ShellHookError(
                f"the {spec.name} start-up file contains malformed or duplicated "
                "TermRecall hook markers; nothing was changed"
            )
        if not enable:
            return raw
        return block if not raw else raw + b"\n" + block
    start, stop = region
    if enable:
        return raw[:start] + block + raw[stop:]
    if start > 0 and raw[start - 1:start] == b"\n":
        return raw[:start - 1] + raw[stop:]
    return raw[:start] + raw[stop:]


# ---------------------------------------------------------------------------
# filesystem guards
# ---------------------------------------------------------------------------


def _lstat(path: Path) -> os.stat_result:
    return os.lstat(path)


def _capture(path: Path, uid: int, what: str) -> BeforeImage:
    try:
        image = capture_before(path, uid, max_bytes=_MAX_RC_BYTES)
    except (UnsafeLifecyclePath, ConcurrentLifecycleChange) as exc:
        raise ShellHookError(f"refusing to touch the {what} at {path}: {exc}") from exc
    if image.kind is ObjectKind.ABSENT:
        return image
    if image.kind is ObjectKind.SYMLINK:
        raise ShellHookError(f"refusing to edit the {what} at {path}: it is a symlink")
    try:
        metadata = _lstat(path)
    except OSError as exc:
        raise ShellHookError(f"cannot inspect the {what} at {path}: {exc}") from exc
    if metadata.st_uid != uid:
        raise ShellHookError(f"refusing to edit the {what} at {path}: it is not owned by the current user")
    return image


def _require_private_dir(directory: Path, uid: int, what: str) -> None:
    try:
        metadata = _lstat(directory)
    except OSError as exc:
        raise ShellHookError(f"cannot inspect the {what} directory {directory}: {exc}") from exc
    if not stat.S_ISDIR(metadata.st_mode):
        raise ShellHookError(f"the {what} directory {directory} is not a directory")
    if metadata.st_uid != uid:
        raise ShellHookError(f"the {what} directory {directory} is not owned by the current user")
    if metadata.st_mode & 0o022:
        raise ShellHookError(f"the {what} directory {directory} must not be group- or world-writable")


def _write(path: Path, content: bytes, mode: int, uid: int, what: str) -> None:
    try:
        atomic_write(path, content, mode, uid)
    except (UnsafeLifecyclePath, OSError) as exc:
        raise ShellHookError(f"writing the {what} at {path} failed: {exc}") from exc


def _unlink(path: Path, uid: int, what: str) -> None:
    absent = BeforeImage(str(path), ObjectKind.ABSENT, None, None, None, None)
    try:
        restore_before(absent, uid)
    except (UnsafeLifecyclePath, OSError) as exc:
        raise ShellHookError(f"removing the {what} at {path} failed: {exc}") from exc


def _refuse_installer_owned(spec: _Shell, paths: LifecyclePaths, raw: bytes) -> None:
    if _INSTALLER_BEGIN in raw or _INSTALLER_END in raw:
        raise ShellHookError(
            f"the {spec.name} start-up file holds an installer-managed TermRecall block; "
            "use termrecall setup --bash enable instead"
        )
    if spec.name == "bash" and paths.manifest.exists():
        raise ShellHookError(
            "an installed TermRecall manifest owns the Bash integration; "
            "use termrecall setup --bash enable instead"
        )


# ---------------------------------------------------------------------------
# public actions
# ---------------------------------------------------------------------------


def status(
    shell: str,
    home: Path,
    env: Mapping[str, str] | None = None,
    *,
    rc: str | Path | None = None,
    uid: int | None = None,
) -> ShellHookStatus:
    """Read one shell's hook installation without changing anything."""
    spec = _spec(shell)
    owner = _uid(uid)
    environment = dict(os.environ if env is None else env)
    hook = hook_path(shell, home, environment)
    try:
        rc_path = resolve_rc_path(shell, home, environment, rc)
    except ShellHookError as exc:
        return ShellHookStatus(spec.name, home, hook, "absent", str(exc))
    try:
        hook_image = capture_before(hook, owner, max_bytes=_MAX_RC_BYTES)
        rc_image = capture_before(rc_path, owner, max_bytes=_MAX_RC_BYTES)
    except (UnsafeLifecyclePath, ConcurrentLifecycleChange) as exc:
        return ShellHookStatus(spec.name, rc_path, hook, "unsafe", f"cannot inspect safely: {exc}")
    for image, path, what in ((hook_image, hook, "hook file"), (rc_image, rc_path, "start-up file")):
        if image.kind is ObjectKind.SYMLINK:
            return ShellHookStatus(spec.name, rc_path, hook, "unsafe", f"the {what} at {path} is a symlink")
        if image.kind is ObjectKind.FILE:
            try:
                metadata = _lstat(path)
            except OSError as exc:
                return ShellHookStatus(spec.name, rc_path, hook, "unsafe", f"cannot inspect {path}: {exc}")
            if metadata.st_uid != owner:
                return ShellHookStatus(spec.name, rc_path, hook, "unsafe", f"the {what} at {path} is not owned by the current user")
    if hook_image.kind is ObjectKind.ABSENT and _owned_region(rc_image.content or b"", spec) is None:
        return ShellHookStatus(spec.name, rc_path, hook, "absent", "no hook is installed")
    packaged = _packaged(spec)
    if hook_image.kind is ObjectKind.FILE and hook_image.content != packaged:
        return ShellHookStatus(spec.name, rc_path, hook, "foreign", f"{hook} is not the packaged hook")
    raw = rc_image.content or b""
    region = _owned_region(raw, spec)
    if region is None:
        return ShellHookStatus(spec.name, rc_path, hook, "foreign", f"{rc_path} has no TermRecall hook block")
    if hook_image.kind is ObjectKind.ABSENT:
        return ShellHookStatus(spec.name, rc_path, hook, "installed", f"hook block present in {rc_path}; the hook file is missing")
    return ShellHookStatus(spec.name, rc_path, hook, "installed", f"hook sourced from {rc_path}")


def enable(
    shell: str,
    home: Path,
    env: Mapping[str, str] | None = None,
    *,
    rc: str | Path | None = None,
    uid: int | None = None,
    dry_run: bool = False,
) -> ShellHookResult:
    """Install the packaged hook and source it from the shell start-up file."""
    spec = _spec(shell)
    owner = _uid(uid)
    environment = dict(os.environ if env is None else env)
    paths = _lifecycle_paths(home, environment)
    hook = paths.config_root / spec.filename
    rc_path = resolve_rc_path(shell, home, environment, rc)
    packaged = _packaged(spec)
    block = _block(spec, hook)

    hook_image = _capture(hook, owner, f"{spec.name} hook file")
    hook_restored_mode = False
    if hook_image.kind is ObjectKind.FILE:
        if hook_image.content != packaged:
            raise ShellHookError(f"refusing to overwrite the unrelated file at {hook}")
        hook_restored_mode = (hook_image.mode or 0) != _PRIVATE_MODE
        hook_changed = hook_restored_mode
    else:
        hook_changed = True

    rc_image = _capture(rc_path, owner, f"{spec.name} start-up file")
    raw = rc_image.content or b""
    _refuse_installer_owned(spec, paths, raw)
    transformed = _transform(raw, spec, block, enable=True)
    rc_changed = rc_image.kind is not ObjectKind.FILE or transformed != raw

    messages: list[str] = []
    warnings: tuple[str, ...] = ()
    if dry_run:
        if hook_changed:
            messages.append(f"would install the {spec.name} hook at {hook}")
        if rc_changed:
            messages.append(f"would source the {spec.name} hook from {rc_path}")
        if not messages:
            messages.append(f"the {spec.name} hook is already installed")
        return ShellHookResult(spec.name, "enable", rc_path, hook, False, tuple(messages))

    if hook_changed:
        try:
            ensure_parent_directory(hook, owner, durable=True)
        except (UnsafeLifecyclePath, OSError) as exc:
            raise ShellHookError(f"cannot prepare {hook.parent}: {exc}") from exc
        _require_private_dir(hook.parent, owner, f"{spec.name} hook")
        _write(hook, packaged, _PRIVATE_MODE, owner, f"{spec.name} hook file")
        if hook_restored_mode:
            messages.append(f"Restored private mode 0600 on the {spec.name} hook at {hook}")
        else:
            messages.append(f"Installed the {spec.name} hook at {hook}")
    if rc_changed:
        mode = rc_image.mode if rc_image.kind is ObjectKind.FILE else _PRIVATE_MODE
        _write(rc_path, transformed, mode or _PRIVATE_MODE, owner, f"{spec.name} start-up file")
        messages.append(f"Sourced the {spec.name} hook from {rc_path}")
    if not messages:
        messages.append(f"the {spec.name} hook is already installed")
    return ShellHookResult(spec.name, "enable", rc_path, hook, hook_changed or rc_changed, tuple(messages))


def disable(
    shell: str,
    home: Path,
    env: Mapping[str, str] | None = None,
    *,
    rc: str | Path | None = None,
    uid: int | None = None,
    dry_run: bool = False,
) -> ShellHookResult:
    """Remove the block and the hook file this module installed, nothing else."""
    spec = _spec(shell)
    owner = _uid(uid)
    environment = dict(os.environ if env is None else env)
    paths = _lifecycle_paths(home, environment)
    hook = paths.config_root / spec.filename
    rc_path = resolve_rc_path(shell, home, environment, rc)
    packaged = _packaged(spec)
    block = _block(spec, hook)

    rc_image = _capture(rc_path, owner, f"{spec.name} start-up file")
    raw = rc_image.content or b""
    _refuse_installer_owned(spec, paths, raw)
    transformed = _transform(raw, spec, block, enable=False)
    rc_changed = rc_image.kind is ObjectKind.FILE and transformed != raw

    hook_image = _capture(hook, owner, f"{spec.name} hook file")
    hook_changed = False
    warnings: list[str] = []
    if hook_image.kind is ObjectKind.FILE:
        if hook_image.content == packaged:
            hook_changed = True
        else:
            warnings.append(f"left {hook} in place because it is not the packaged hook")

    messages: list[str] = []
    if dry_run:
        if rc_changed:
            messages.append(f"would remove the {spec.name} hook block from {rc_path}")
        if hook_changed:
            messages.append(f"would remove the {spec.name} hook file {hook}")
        if not messages:
            messages.append(f"no {spec.name} hook is installed")
        return ShellHookResult(spec.name, "disable", rc_path, hook, False, tuple(messages), tuple(warnings))

    if rc_changed:
        _write(rc_path, transformed, rc_image.mode or _PRIVATE_MODE, owner, f"{spec.name} start-up file")
        messages.append(f"Removed the {spec.name} hook block from {rc_path}")
    if hook_changed:
        _unlink(hook, owner, f"{spec.name} hook file")
        messages.append(f"Removed the {spec.name} hook file {hook}")
    if not messages:
        messages.append(f"no {spec.name} hook is installed")
    return ShellHookResult(
        spec.name, "disable", rc_path, hook, rc_changed or hook_changed, tuple(messages), tuple(warnings)
    )

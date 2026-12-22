# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in macOS LaunchAgent registration for the periodic agent collector.

Nothing here installs, loads, disables, or removes anything implicitly: every
mutation happens only because the user explicitly asked for it with
``termrecall launchd enable|disable|remove`` or
``termrecall setup --launchd enable|disable``.  ``termrecall doctor`` and
``termrecall status`` only read.

The registered file is ``~/Library/LaunchAgents/<LABEL>.plist`` written as a
private (mode 0600) regular file owned by the current user.  A file that
TermRecall did not write is never overwritten, never followed through a
symlink, and never removed: ownership is proven structurally (the plist must
parse, carry the TermRecall label, the exact ``agents --collect`` argument
tail, an absolute executable, and no foreign keys) in addition to the
owner/mode checks.  All filesystem work goes through the descriptor-relative
:mod:`termrecall.lifecycle_fs` primitives, so no symlinked path component can
redirect a write or a deletion.

``launchctl`` is only ever invoked from an explicit enable/disable/remove on
Darwin, best effort: a failure is reported as a warning and never rolls back
the file registration, because launchd loads ``~/Library/LaunchAgents`` at the
next login regardless.
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence
from xml.sax.saxutils import escape as xml_escape

from termrecall.installer_contract import BeforeImage, ObjectKind
from termrecall.lifecycle_fs import (
    ConcurrentLifecycleChange,
    UnsafeLifecyclePath,
    atomic_write,
    capture_before,
    ensure_parent_directory,
    restore_before,
)

__all__ = [
    "LABEL",
    "PLIST_NAME",
    "TEMPLATE_PATH",
    "LaunchdError",
    "LaunchdResult",
    "LaunchdStatus",
    "agents_dir",
    "disable",
    "install",
    "plist_path",
    "remove",
    "render_plist",
    "resolve_executable",
    "status",
    "validate_executable",
]

LABEL = "io.github.ayushparkara.termrecall.agents"
PLIST_NAME = f"{LABEL}.plist"
TEMPLATE_PATH = Path(__file__).resolve().parent / "data" / "launchd" / PLIST_NAME

_PLACEHOLDER = "__TERMRECALL_BIN__"
_PROGRAM_TAIL = ("agents", "--collect")
_TEMPLATE_KEYS = frozenset(
    {"Label", "ProgramArguments", "RunAtLoad", "StartInterval", "ProcessType", "Umask", "Disabled"}
)
_MAX_PLIST_BYTES = 64 * 1024
_PRIVATE_MODE = 0o600
_LAUNCHCTL_TIMEOUT = 15.0

#: A ``launchctl`` stand-in used by tests; returns ``(exit code, output)``.
Runner = Callable[[Sequence[str]], tuple[int, str]]


class LaunchdError(RuntimeError):
    """A registration request was refused; nothing was changed."""


@dataclass(frozen=True, slots=True)
class LaunchdResult:
    """The outcome of one explicit registration action."""

    action: str
    path: Path
    changed: bool
    messages: tuple[str, ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class LaunchdStatus:
    """A read-only view of the registration target."""

    path: Path
    state: str  # absent | installed | disabled | foreign | unsafe
    executable: str | None
    detail: str

    @property
    def registered(self) -> bool:
        return self.state in {"installed", "disabled"}


# ---------------------------------------------------------------------------
# paths and platform
# ---------------------------------------------------------------------------


def _platform() -> str:
    return sys.platform


def _uid(uid: int | None) -> int:
    return os.getuid() if uid is None else uid


def _canonical(path: Path, what: str) -> Path:
    text = os.fspath(path)
    if not os.path.isabs(text) or os.path.normpath(text) != text:
        raise LaunchdError(f"{what} must be a canonical absolute path: {text}")
    return Path(text)


def agents_dir(home: Path) -> Path:
    """Return ``~/Library/LaunchAgents`` for ``home``."""
    return _canonical(Path(home), "home") / "Library" / "LaunchAgents"


def plist_path(home: Path) -> Path:
    """Return the single file this module may ever write or remove."""
    return agents_dir(home) / PLIST_NAME


# ---------------------------------------------------------------------------
# rendering and executable validation
# ---------------------------------------------------------------------------


def _template_text() -> str:
    try:
        text = TEMPLATE_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        raise LaunchdError(f"the bundled launchd template is unreadable at {TEMPLATE_PATH}") from exc
    if text.count(_PLACEHOLDER) != 1:
        raise LaunchdError("the bundled launchd template lost its executable placeholder")
    if text.count("</dict>") != 1:
        raise LaunchdError("the bundled launchd template has an unexpected shape")
    return text


def _parse(raw: bytes) -> dict | None:
    try:
        data = plistlib.loads(raw)
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _owned_payload(raw: bytes) -> tuple[str, bool] | None:
    """Return ``(executable, disabled)`` when ``raw`` is a TermRecall plist."""
    data = _parse(raw)
    if data is None or data.get("Label") != LABEL:
        return None
    if set(data) - _TEMPLATE_KEYS:
        return None
    arguments = data.get("ProgramArguments")
    if not isinstance(arguments, list) or len(arguments) != len(_PROGRAM_TAIL) + 1:
        return None
    if not all(isinstance(item, str) for item in arguments):
        return None
    if tuple(arguments[1:]) != _PROGRAM_TAIL or not os.path.isabs(arguments[0]):
        return None
    return arguments[0], data.get("Disabled") is True


def validate_executable(executable: str, *, require_existing: bool = True) -> str:
    """Return ``executable`` when it is an acceptable absolute program path."""
    if not isinstance(executable, str) or not executable:
        raise LaunchdError("provide an absolute path to the termrecall executable")
    if not os.path.isabs(executable):
        raise LaunchdError(f"the termrecall executable must be an absolute path: {executable}")
    if any(ord(char) < 32 or ord(char) == 127 for char in executable):
        raise LaunchdError("the termrecall executable path contains control characters")
    if not require_existing:
        return executable
    try:
        metadata = os.stat(executable)
    except OSError as exc:
        raise LaunchdError(f"the termrecall executable is not available at {executable}") from exc
    if not stat.S_ISREG(metadata.st_mode):
        raise LaunchdError(f"the termrecall executable is not a regular file: {executable}")
    if metadata.st_mode & 0o022:
        raise LaunchdError(f"the termrecall executable must not be group- or world-writable: {executable}")
    if not os.access(executable, os.X_OK):
        raise LaunchdError(f"the termrecall executable is not executable: {executable}")
    return executable


def resolve_executable(explicit: str | None = None) -> str:
    """Return the explicit executable, else the absolute ``termrecall`` on PATH."""
    if explicit is not None:
        if not explicit:
            raise LaunchdError("provide an absolute path to the termrecall executable")
        return explicit
    found = shutil.which("termrecall")
    if not found:
        raise LaunchdError("termrecall was not found on PATH; pass --executable with an absolute path")
    return found


def render_plist(executable: str, *, disabled: bool = False) -> str:
    """Render the LaunchAgent plist for one absolute executable path."""
    validated = validate_executable(executable, require_existing=False)
    text = _template_text().replace(_PLACEHOLDER, xml_escape(validated))
    if disabled:
        text = text.replace("</dict>", "  <key>Disabled</key>\n  <true/>\n</dict>")
    data = _parse(text.encode("utf-8"))
    expected = [validated, *_PROGRAM_TAIL]
    if data is None or data.get("Label") != LABEL or data.get("ProgramArguments") != expected:
        raise LaunchdError("the rendered launchd plist did not round-trip")
    if (data.get("Disabled") is True) is not disabled:
        raise LaunchdError("the rendered launchd plist has the wrong Disabled state")
    return text


# ---------------------------------------------------------------------------
# filesystem guards
# ---------------------------------------------------------------------------


def _lstat(path: Path) -> os.stat_result:
    return os.lstat(path)


def _owner_problem(path: Path, uid: int) -> str | None:
    try:
        metadata = _lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"{path} cannot be inspected: {exc}"
    if metadata.st_uid != uid:
        return f"{path} is not owned by the current user"
    return None


def _prepare_agents_dir(home: Path, uid: int, *, create: bool = True) -> Path:
    directory = agents_dir(home)
    if create:
        try:
            ensure_parent_directory(directory / PLIST_NAME, uid, durable=True)
        except (UnsafeLifecyclePath, OSError) as exc:
            raise LaunchdError(f"cannot prepare {directory}: {exc}") from exc
    problem = _owner_problem(directory, uid)
    if problem:
        raise LaunchdError(problem)
    try:
        metadata = _lstat(directory)
    except OSError as exc:
        raise LaunchdError(f"cannot inspect {directory}: {exc}") from exc
    if not stat.S_ISDIR(metadata.st_mode):
        raise LaunchdError(f"{directory} is not a directory")
    if metadata.st_mode & 0o022:
        raise LaunchdError(f"{directory} must not be group- or world-writable")
    return directory


def _capture_owned(path: Path, uid: int) -> BeforeImage:
    """Capture ``path``, refusing anything TermRecall may not touch."""
    try:
        image = capture_before(path, uid, max_bytes=_MAX_PLIST_BYTES)
    except (UnsafeLifecyclePath, ConcurrentLifecycleChange) as exc:
        raise LaunchdError(f"refusing to touch {path}: {exc}") from exc
    if image.kind is ObjectKind.ABSENT:
        return image
    if image.kind is ObjectKind.SYMLINK:
        raise LaunchdError(f"refusing to write through the symlink at {path}")
    problem = _owner_problem(path, uid)
    if problem:
        raise LaunchdError(problem)
    mode = image.mode or 0
    if mode != _PRIVATE_MODE:
        raise LaunchdError(f"refusing to modify {path}: expected mode 0600, found {mode:04o}")
    if _owned_payload(image.content or b"") is None:
        raise LaunchdError(f"refusing to overwrite the unrelated file at {path}")
    return image


def _write_plist(path: Path, content: bytes, uid: int, image: BeforeImage) -> None:
    current = _capture_owned(path, uid)
    if (
        current.kind is not image.kind
        or current.mode != image.mode
        or current.content_sha256 != image.content_sha256
    ):
        raise LaunchdError(f"{path} changed while it was being updated; nothing was written")
    try:
        atomic_write(path, content, _PRIVATE_MODE, uid)
    except (UnsafeLifecyclePath, OSError) as exc:
        raise LaunchdError(f"writing {path} failed: {exc}") from exc
    verified = _capture_owned(path, uid)
    if verified.kind is not ObjectKind.FILE or verified.content_sha256 != hashlib.sha256(content).hexdigest():
        raise LaunchdError(f"{path} does not hold the expected registration after the write")


def _unlink_plist(path: Path, uid: int) -> None:
    absent = BeforeImage(str(path), ObjectKind.ABSENT, None, None, None, None)
    try:
        restore_before(absent, uid)
    except (UnsafeLifecyclePath, OSError) as exc:
        raise LaunchdError(f"removing {path} failed: {exc}") from exc
    try:
        remaining = capture_before(path, uid, max_bytes=_MAX_PLIST_BYTES)
    except (UnsafeLifecyclePath, ConcurrentLifecycleChange) as exc:
        raise LaunchdError(f"cannot verify the removal of {path}: {exc}") from exc
    if remaining.kind is not ObjectKind.ABSENT:
        raise LaunchdError(f"{path} still exists after the removal")


def _prune_empty_agents_dir(home: Path, uid: int) -> bool:
    directory = agents_dir(home)
    try:
        metadata = _lstat(directory)
    except OSError:
        return False
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != uid:
        return False
    try:
        if os.listdir(directory):
            return False
        os.rmdir(directory)
    except OSError:
        return False
    return True


# ---------------------------------------------------------------------------
# launchctl (explicit actions only, best effort)
# ---------------------------------------------------------------------------


def _launchctl(argv: Sequence[str]) -> tuple[int, str]:
    try:
        completed = subprocess.run(
            ["launchctl", *argv],
            capture_output=True,
            text=True,
            timeout=_LAUNCHCTL_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    return completed.returncode, (completed.stderr or completed.stdout or "").strip()


def _service_target(uid: int) -> str:
    return f"gui/{uid}/{LABEL}"


def _bootstrap(path: Path, uid: int, platform: str, runner: Runner | None) -> tuple[str, ...]:
    if platform != "darwin":
        return ()
    run = _launchctl if runner is None else runner
    code, output = run(("bootstrap", f"gui/{uid}", str(path)))
    if code == 0:
        return ()
    detail = f": {output}" if output else ""
    return (
        f"launchctl could not load the agent now (exit {code}{detail}); "
        f"it is registered and launchd loads it at your next login",
    )


def _bootout(path: Path, uid: int, platform: str, runner: Runner | None) -> tuple[str, ...]:
    if platform != "darwin":
        return ()
    run = _launchctl if runner is None else runner
    code, output = run(("bootout", _service_target(uid)))
    if code == 0:
        return ()
    detail = f": {output}" if output else ""
    return (
        f"launchctl could not stop a loaded agent now (exit {code}{detail}); "
        f"run: launchctl bootout {_service_target(uid)}",
    )


# ---------------------------------------------------------------------------
# public actions
# ---------------------------------------------------------------------------


def status(home: Path, *, uid: int | None = None) -> LaunchdStatus:
    """Read the registration target without changing anything."""
    owner = _uid(uid)
    path = plist_path(home)
    try:
        image = capture_before(path, owner, max_bytes=_MAX_PLIST_BYTES)
    except (UnsafeLifecyclePath, ConcurrentLifecycleChange) as exc:
        return LaunchdStatus(path, "unsafe", None, f"{path} cannot be inspected safely: {exc}")
    if image.kind is ObjectKind.ABSENT:
        return LaunchdStatus(path, "absent", None, "no TermRecall LaunchAgent is registered")
    if image.kind is ObjectKind.SYMLINK:
        return LaunchdStatus(path, "unsafe", None, f"{path} is a symlink; TermRecall never follows or replaces it")
    problem = _owner_problem(path, owner)
    if problem:
        return LaunchdStatus(path, "unsafe", None, problem)
    mode = image.mode or 0
    if mode != _PRIVATE_MODE:
        return LaunchdStatus(path, "unsafe", None, f"{path} must be mode 0600 (found {mode:04o})")
    payload = _owned_payload(image.content or b"")
    if payload is None:
        return LaunchdStatus(path, "foreign", None, f"{path} is not a TermRecall agent plist")
    executable, disabled = payload
    if disabled:
        return LaunchdStatus(path, "disabled", executable, f"registered executable {executable}; the agent is disabled")
    return LaunchdStatus(path, "installed", executable, f"registered executable {executable}")


def install(
    home: Path,
    executable: str | None = None,
    *,
    uid: int | None = None,
    platform: str | None = None,
    runner: Runner | None = None,
    load: bool = True,
    dry_run: bool = False,
) -> LaunchdResult:
    """Register the LaunchAgent; the only action that creates the plist."""
    owner = _uid(uid)
    active = _platform() if platform is None else platform
    if active != "darwin":
        raise LaunchdError("launchd registration is only supported on macOS")
    path = plist_path(home)
    target = validate_executable(resolve_executable(executable), require_existing=True)
    content = render_plist(target).encode("utf-8")
    directory = agents_dir(home)
    if dry_run and not os.path.lexists(directory):
        return LaunchdResult(
            "enable", path, False,
            (f"would create {directory} and register the TermRecall LaunchAgent at {path} for {target}",),
        )
    _prepare_agents_dir(home, owner, create=not dry_run)
    image = _capture_owned(path, owner)
    if image.kind is ObjectKind.FILE and image.content == content:
        messages = (f"LaunchAgent already registered at {path}",)
        changed = False
    elif dry_run:
        messages = (f"would register the TermRecall LaunchAgent at {path} for {target}",)
        changed = False
    else:
        _write_plist(path, content, owner, image)
        messages = (f"Registered the TermRecall LaunchAgent at {path} for {target}",)
        changed = True
    warnings = () if (dry_run or not load) else _bootstrap(path, owner, active, runner)
    return LaunchdResult("enable", path, changed, messages, warnings)


def disable(
    home: Path,
    *,
    uid: int | None = None,
    platform: str | None = None,
    runner: Runner | None = None,
    dry_run: bool = False,
) -> LaunchdResult:
    """Keep the registration but mark the agent disabled and stop it now."""
    owner = _uid(uid)
    active = _platform() if platform is None else platform
    path = plist_path(home)
    image = _capture_owned(path, owner)
    if image.kind is ObjectKind.ABSENT:
        return LaunchdResult("disable", path, False, (f"No TermRecall LaunchAgent is registered at {path}",))
    payload = _owned_payload(image.content or b"")
    if payload is None:  # defensive: _capture_owned already proved ownership
        raise LaunchdError(f"refusing to modify the unrelated file at {path}")
    executable, already_disabled = payload
    content = render_plist(executable, disabled=True).encode("utf-8")
    if image.content == content:
        messages = (f"LaunchAgent at {path} is already disabled",)
        changed = False
    elif dry_run:
        messages = (f"would disable the TermRecall LaunchAgent at {path}",)
        changed = False
    else:
        _write_plist(path, content, owner, image)
        messages = (f"Disabled the TermRecall LaunchAgent at {path}",)
        changed = True
    warnings = () if dry_run else _bootout(path, owner, active, runner)
    if already_disabled and not changed:
        warnings = ()
    return LaunchdResult("disable", path, changed, messages, warnings)


def remove(
    home: Path,
    *,
    uid: int | None = None,
    platform: str | None = None,
    runner: Runner | None = None,
    dry_run: bool = False,
) -> LaunchdResult:
    """Remove only the plist this module wrote, plus an emptied directory."""
    owner = _uid(uid)
    active = _platform() if platform is None else platform
    path = plist_path(home)
    image = _capture_owned(path, owner)
    if image.kind is ObjectKind.ABSENT:
        return LaunchdResult("remove", path, False, (f"No TermRecall LaunchAgent is registered at {path}",))
    if dry_run:
        return LaunchdResult("remove", path, False, (f"would remove the TermRecall LaunchAgent at {path}",))
    _unlink_plist(path, owner)
    messages = [f"Removed the TermRecall LaunchAgent at {path}"]
    if _prune_empty_agents_dir(home, owner):
        messages.append(f"Removed the emptied {agents_dir(home)} directory")
    warnings = _bootout(path, owner, active, runner)
    return LaunchdResult("remove", path, True, tuple(messages), warnings)

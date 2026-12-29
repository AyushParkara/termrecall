# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import stat
from collections.abc import Callable, Set as AbstractSet, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path, PurePosixPath

from termrecall.adapters.base import LaunchAction, LaunchItem, TerminalAdapter
from termrecall.adapters.registry import SUPPORTED_ADAPTERS
from termrecall.adapters.resume import NATIVE_HISTORY_TOOLS
from termrecall.codex_capture import resolve_bound_codex
from termrecall.pi_capture import resolve_bound_pi
from termrecall.omp_capture import resolve_bound_omp
from termrecall.classifier import _parse_one_simple_command, classify_command
from termrecall.model import (
    CommandDisposition,
    CommandRecord,
    RecoveryItemRecord,
    RecoveryRecord,
    RestorationLevel,
    RestoreAttempt,
    ResumeChoices,
    SCHEMA_VERSION,
    ShellRecord,
    Snapshot,
    validate_resume_choices,
)
from termrecall.processes import ProcessProbe, ProcessStatus
from termrecall.protocol import RedactedDisplay, SafeExternalText
from termrecall.resume_selection import resume_options
from termrecall.zsh_argv import ZshArgvError, reviewable_argv, verify_zsh_argv


def captured_agent_tool(command: CommandRecord | None) -> str:
    if command is None or not command.active:
        return ""
    if command.argv:
        name = PurePosixPath(command.argv[0]).name.lower()
        return name if name in NATIVE_HISTORY_TOOLS else ""
    try:
        name = _parse_one_simple_command(command.executable or command.display).executable
    except ValueError:
        return ""
    return name if name in NATIVE_HISTORY_TOOLS else ""


def bound_agent_argv(
    shell: ShellRecord, tool: str, home: Path,
    *, executable_resolver: Callable[[str], str | None] | None = None,
) -> tuple[str, ...]:
    """Return native argv only for a verified saved conversation."""
    if tool == "pi":
        argv = resolve_bound_pi(shell.pi_binding, home)
    elif tool == "codex":
        argv = resolve_bound_codex(shell.codex_binding, home)
    elif tool == "omp":
        argv = resolve_bound_omp(shell.omp_binding, home, Path(shell.cwd))
    else:
        return ()
    if argv and executable_resolver is not None:
        # A relocated Codex store uses env to set CODEX_HOME before invoking Codex.
        if executable_resolver(tool) is None or (argv[0] != tool and executable_resolver(argv[0]) is None):
            return ()
    return argv


def reviewed_replay_display(command: CommandRecord | None) -> RedactedDisplay | None:
    """Only offer ordinary replay when the stored command can be reviewed."""
    if command is None or command.disposition is not CommandDisposition.REPLAYABLE or captured_agent_tool(command):
        return None
    try:
        return RedactedDisplay.from_command_record(command)
    except ValueError:
        return None


def reviewed_replay_argv(command: CommandRecord | None) -> tuple[str, ...] | None:
    """Return the recorded argv an approved replay may execute.

    The argv is re-derived from the recorded text every time, so a replay can
    never run words the reviewed command does not spell.  A command captured
    without a provable argv returns ``None``: there is nothing to replay, and
    nothing is invented from a process name or a display string.
    """
    if command is None or command.argv is None or not command.active:
        return None
    if command.disposition is not CommandDisposition.REPLAYABLE:
        return None
    if captured_agent_tool(command):
        # Agents resume a verified saved conversation, never a recorded argv.
        return None
    source = command.executable or command.display
    if classify_command(source, command.sequence).record != replace(command, argv=None):
        return None
    try:
        argv = verify_zsh_argv(source, command.argv)
    except ZshArgvError:
        return None
    return reviewable_argv(argv)


class RecoveryReason(StrEnum):
    PREVIOUS_BOOT = "previous_boot"
    SAME_BOOT_DEAD = "same_boot_dead"
    EXPLICIT_EXIT = "explicit_exit"
    STILL_ALIVE = "still_alive"
    PROCESS_UNKNOWN = "process_unknown"


_SAFE_RECOVERY_REASONS = {
    RecoveryReason.PREVIOUS_BOOT: "previous_boot",
    RecoveryReason.SAME_BOOT_DEAD: "same_boot_dead",
    RecoveryReason.EXPLICIT_EXIT: "explicit_exit",
    RecoveryReason.STILL_ALIVE: "still_alive",
    RecoveryReason.PROCESS_UNKNOWN: "process_unknown",
}
assert set(_SAFE_RECOVERY_REASONS) == set(RecoveryReason)
assert {value for value in _SAFE_RECOVERY_REASONS.values()} == {
    reason.value for reason in RecoveryReason
}


def safe_recovery_reason(reason: RecoveryReason) -> SafeExternalText:
    if not isinstance(reason, RecoveryReason):
        raise TypeError("recovery reason provenance requires RecoveryReason")
    return SafeExternalText.catalog(_SAFE_RECOVERY_REASONS[reason])


@dataclass(frozen=True, slots=True)
class RecoveryItem:
    item_id: str
    shell: ShellRecord
    reason: RecoveryReason
    level: RestorationLevel
    directory: Path
    directory_warning: str | None
    replay_display: str | None
    replay_eligible: bool
    replay_argv: tuple[str, ...] | None = None


@dataclass(frozen=True, slots=True)
class RecoveryWorkspace:
    workspace_id: str
    items: Sequence[RecoveryItem]
    diagnostics: Sequence[str]

    def __post_init__(self) -> None:
        object.__setattr__(self, "items", tuple(self.items))
        object.__setattr__(self, "diagnostics", tuple(self.diagnostics))


def _reviewed_item_replay(shell: ShellRecord, supported: bool) -> tuple[str | None, tuple[str, ...] | None, bool]:
    """Return (display, argv, eligible) for one recoverable shell.

    A captured Zsh command is replayable only from its recorded argv: the
    typed line alone cannot prove which words the shell executed.  Other
    shells keep the reviewed display-text behaviour.
    """
    command = shell.command
    display = reviewed_replay_display(command) if supported else None
    argv = reviewed_replay_argv(command) if supported else None
    if shell.shell_kind == "zsh":
        eligible = argv is not None
    else:
        eligible = display is not None
    return (display.value if display is not None else None), argv, eligible


def reconcile(
    snapshot: Snapshot,
    current_boot_id: str,
    probe: Callable[[object], ProcessProbe],
    home: Path,
    *,
    directory_resolver: Callable[[Path, Path], tuple[Path, str | None]] | None = None,
) -> RecoveryWorkspace | None:
    candidates: list[tuple[ShellRecord, RecoveryReason]] = []
    diagnostics: list[str] = []
    for shell in sorted(snapshot.shells, key=lambda item: item.shell_id):
        if shell.termination is not None and shell.termination.value == RecoveryReason.EXPLICIT_EXIT.value:
            continue
        if shell.identity.boot_id != current_boot_id:
            candidates.append((shell, RecoveryReason.PREVIOUS_BOOT))
            continue
        result = probe(shell.identity)
        if result.status is ProcessStatus.DEAD:
            candidates.append((shell, RecoveryReason.SAME_BOOT_DEAD))
        elif result.status is ProcessStatus.UNKNOWN:
            diagnostics.append(
                f"process status unknown for shell {shell.shell_id}; not recoverable"
            )

    if not candidates and not diagnostics:
        return None

    identity = {
        "generation": snapshot.generation,
        "items": [
            {
                "shell_id": shell.shell_id,
                "boot_id": shell.identity.boot_id,
                "pid": shell.identity.pid,
                "start_time": shell.identity.start_time,
                "reason": reason.value,
            }
            for shell, reason in candidates
        ],
    }
    workspace_id = hashlib.sha256(_canonical_json(identity)).hexdigest()[:24]
    items: list[RecoveryItem] = []
    resolve = directory_resolver or resolve_directory
    for shell, reason in candidates:
        directory, warning = resolve(Path(shell.cwd), home)
        supported = shell.adapter in SUPPORTED_ADAPTERS
        display, argv, eligible = _reviewed_item_replay(shell, supported)
        items.append(
            RecoveryItem(
                item_id=shell.shell_id,
                shell=shell,
                reason=reason,
                level=(
                    RestorationLevel.UNAVAILABLE
                    if not supported
                    else RestorationLevel.RECONSTRUCTED
                    if eligible
                    else RestorationLevel.PARTIAL
                ),
                directory=directory,
                directory_warning=warning,
                replay_display=display,
                replay_eligible=eligible,
                replay_argv=argv,
            )
        )
    return RecoveryWorkspace(workspace_id, tuple(items), tuple(diagnostics))


def resolve_directory(recorded: Path, home: Path) -> tuple[Path, str | None]:
    recorded = Path(recorded)
    home = Path(home)
    candidate = recorded
    while True:
        if _usable_directory(candidate):
            if candidate == recorded:
                return candidate, None
            return candidate, f"{recorded} missing; using {candidate}"
        parent = candidate.parent
        if parent == candidate:
            break
        candidate = parent
    if not _usable_directory(home):
        raise ValueError("home directory is not usable")
    return home, f"{recorded} missing; using {home}"


def _usable_directory(path: Path) -> bool:
    try:
        metadata = path.lstat()
    except OSError:
        return False
    return stat.S_ISDIR(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode) and os.access(
        path, os.R_OK | os.X_OK
    )


def record_from_workspace(workspace: RecoveryWorkspace, snapshot: Snapshot) -> RecoveryRecord:
    return RecoveryRecord(
        SCHEMA_VERSION,
        workspace.workspace_id,
        snapshot.generation,
        snapshot.captured_at,
        tuple(
            RecoveryItemRecord(item.item_id, item.shell, item.reason.value)
            for item in workspace.items
        ),
        (),
        (),
    )


def workspace_from_record(record: RecoveryRecord, home: Path) -> RecoveryWorkspace:
    items: list[RecoveryItem] = []
    for stored in sorted(record.items, key=lambda item: item.item_id):
        directory, warning = resolve_directory(Path(stored.shell.cwd), home)
        supported = stored.shell.adapter in SUPPORTED_ADAPTERS
        display, argv, eligible = _reviewed_item_replay(stored.shell, supported)
        try:
            reason = RecoveryReason(stored.reason)
        except ValueError:
            reason = RecoveryReason.PREVIOUS_BOOT if stored.reason == "prior_boot" else RecoveryReason.PROCESS_UNKNOWN
        level = (
            RestorationLevel.UNAVAILABLE
            if not supported
            else RestorationLevel.RECONSTRUCTED
            if eligible
            else RestorationLevel.PARTIAL
        )
        items.append(
            RecoveryItem(
                stored.item_id,
                stored.shell,
                reason,
                level,
                directory,
                warning,
                display,
                eligible,
                argv,
            )
        )
    return RecoveryWorkspace(record.workspace_id, tuple(items), ())


def derive_attempt_id(
    workspace_id: str,
    selected_item_ids: Sequence[str],
    approved_item_ids: AbstractSet[str],
    adapter: TerminalAdapter,
    *,
    source_attempt_id: str | None = None,
    resume_choices: ResumeChoices = (),
) -> str:
    identity: dict[str, object] = {
        "workspace_id": workspace_id,
        "selected_item_ids": sorted(selected_item_ids),
        "approved_item_ids": sorted(approved_item_ids),
        "adapter": getattr(adapter, "name", adapter.__class__.__name__),
    }
    if source_attempt_id is not None:
        identity["source_attempt_id"] = source_attempt_id
    if resume_choices:
        identity["resume_choices"] = dict(resume_choices)
    return hashlib.sha256(_canonical_json(identity)).hexdigest()[:24]


def build_attempt(
    record: RecoveryRecord,
    selected_item_ids: Sequence[str],
    approved_item_ids: AbstractSet[str],
    adapter: TerminalAdapter,
    executable_resolver: Callable[[str], str | None] = shutil.which,
    *,
    source_attempt_id: str | None = None,
    home: Path | None = None,
    resume_choices: ResumeChoices = (),
) -> tuple[RestoreAttempt, Sequence[LaunchAction]]:
    selected = tuple(selected_item_ids)
    approved = frozenset(approved_item_ids)
    choices = dict(validate_resume_choices(dict(resume_choices), tuple(approved)))
    home = home or Path.home()
    item_by_id = {item.item_id: item for item in record.items}
    launches: list[LaunchItem] = []
    missing_executable: set[str] = set()
    unsupported_adapter: set[str] = set()
    unavailable_resume: set[str] = set()
    unavailable_directory: set[str] = set()
    unreplayable_command: set[str] = set()
    supports_native_argv = getattr(adapter, "supports_native_argv", False)
    for item_id in selected:
        stored = item_by_id[item_id]
        if stored.shell.adapter not in SUPPORTED_ADAPTERS:
            unsupported_adapter.add(item_id)
            continue
        command = stored.shell.command
        approved_command: str | None = None
        native_argv = None
        directory, directory_warning = resolve_directory(Path(stored.shell.cwd), home)
        tool = captured_agent_tool(command)
        if item_id in choices:
            candidate = (
                resume_options(tool, directory, home).get(choices[item_id])
                if not directory_warning else None
            )
            if not candidate:
                unavailable_resume.add(item_id)
                continue
            argv = tuple(shlex.split(candidate.resume_command))
            if not argv or executable_resolver(argv[0]) is None:
                unavailable_resume.add(item_id)
                continue
            if supports_native_argv:
                native_argv = argv
            else:
                approved_command = candidate.resume_command
        if item_id in approved and command is not None and command.active:
            if tool:
                if (item_id not in choices and stored.shell.adapter in {"gnome-terminal", "kitty"}
                        and supports_native_argv and not directory_warning):
                    native_argv = bound_agent_argv(
                        stored.shell, tool, home, executable_resolver=executable_resolver,
                    ) or None
                if item_id not in choices and not native_argv:
                    unavailable_resume.add(item_id)
                    continue
            elif stored.shell.shell_kind == "zsh":
                # A captured Zsh command replays only from the argv the shell
                # recorded.  Without one there is nothing to run: the item
                # falls back to its directory instead of guessing a command.
                argv = reviewed_replay_argv(command)
                if argv is None:
                    unreplayable_command.add(item_id)
                elif directory_warning:
                    unavailable_directory.add(item_id)
                    continue
                else:
                    native_argv = argv
            elif command.executable and reviewed_replay_display(command) is not None:
                executable = _parse_one_simple_command(command.executable).executable
                if executable_resolver(executable) is None:
                    missing_executable.add(item_id)
                else:
                    approved_command = command.executable
        shell_kind = None
        if stored.shell.adapter in {"gnome-terminal", "kitty"}:
            shell_kind = stored.shell.shell_kind
            if shell_kind == "zsh" and (approved_command or native_argv) and directory_warning:
                unavailable_directory.add(item_id)
                continue
        launches.append(LaunchItem(
            item_id, directory, approved_command, native_argv, stored.shell.placement, shell_kind,
            title=stored.shell.title, gnome_profile=stored.shell.profile,
        ))

    attempt_id = derive_attempt_id(
        record.workspace_id,
        selected,
        approved,
        adapter,
        source_attempt_id=source_attempt_id,
        resume_choices=tuple(choices.items()),
    )
    attempt = RestoreAttempt(
        attempt_id, record.workspace_id, selected, tuple(sorted(approved)), (), tuple(choices.items()),
    )
    actions = tuple(adapter.plan(tuple(launches)))
    actions = (
        *actions,
        *(
            LaunchAction(
                (item_id,),
                (),
                RestorationLevel.UNAVAILABLE,
                ("unsupported adapter",),
            )
            for item_id in selected
            if item_id in unsupported_adapter
        ),
        *(
            LaunchAction((item_id,), (), RestorationLevel.UNAVAILABLE, ("selected conversation unavailable",))
            for item_id in selected if item_id in unavailable_resume
        ),
        *(
            LaunchAction((item_id,), (), RestorationLevel.UNAVAILABLE, ("recorded directory unavailable",))
            for item_id in selected if item_id in unavailable_directory
        ),
    )
    if missing_executable:
        actions = tuple(
            replace(
                action,
                warnings=(*action.warnings, "executable unavailable"),
            )
            if set(action.item_ids) & missing_executable
            else action
            for action in actions
        )
    if unreplayable_command:
        actions = tuple(
            replace(
                action,
                warnings=(*action.warnings, "recorded command arguments unavailable"),
            )
            if set(action.item_ids) & unreplayable_command
            else action
            for action in actions
        )
    return attempt, actions


def _canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

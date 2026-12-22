# SPDX-License-Identifier: GPL-3.0-or-later

"""Shared preflight and outcome helpers for the XFCE4, Konsole, Kitty and Ghostty adapters."""

from __future__ import annotations

import shlex
import subprocess
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor

from termrecall.adapters.base import LaunchAction, LaunchItem
from termrecall.model import Outcome, OutcomeKind, RestorationLevel

UNAVAILABLE_WARNING = "terminal executable unavailable"
FOREGROUND_LAUNCH_TIMEOUT = 5.0
_FOREGROUND_LAUNCH_WORKERS = 8

Resolver = Callable[[str], str | None]
Runner = Callable[..., subprocess.CompletedProcess[str]]


# Run the approved argv as a child and open the normal interactive shell when
# it exits. The noninteractive wrapper skips user startup scripts.
_ZSH_REPLAY = (
    '[[ -t 0 && -t 1 ]] || { printf \'termrecall: refusing to replay without an interactive terminal\\n\' >&2; exit 2; }; '
    'builtin cd -- "$1" || exit; shift; '
    # A replay must never inherit the capture plumbing of the shell that
    # requested it: the resumed shell installs its own bridge, and the
    # replayed command cannot write frames into someone else's session.  The
    # restore title/profile are held back across the replayed command and
    # handed to the resumed shell, which is the only shell allowed to report
    # them: unsetting them outright would lose the captured tab metadata.
    '__termrecall_saved_title=${TERMRECALL_RESTORE_TITLE-}; '
    '__termrecall_saved_profile=${TERMRECALL_RESTORE_PROFILE-}; '
    '__termrecall_keeps_title=${+TERMRECALL_RESTORE_TITLE}; '
    '__termrecall_keeps_profile=${+TERMRECALL_RESTORE_PROFILE}; '
    'unset TERMRECALL_BRIDGE_FD TERMRECALL_BRIDGE_PID TERMRECALL_SHELL_ID '
    'TERMRECALL_COMMAND_SEQUENCE TERMRECALL_ACTIVE_COMMAND '
    'TERMRECALL_RESTORE_TITLE TERMRECALL_RESTORE_PROFILE; '
    'trap : INT; (exec -- "$@"); replay_status=$?; '
    "[ \"$replay_status\" -eq 0 ] || printf 'termrecall: command exited with status %s\\n' \"$replay_status\" >&2; "
    '[[ $__termrecall_keeps_title == 1 ]] && export TERMRECALL_RESTORE_TITLE="$__termrecall_saved_title"; '
    '[[ $__termrecall_keeps_profile == 1 ]] && export TERMRECALL_RESTORE_PROFILE="$__termrecall_saved_profile"; '
    'exec "$0" -i'
)
_ZSH_UNPREFIX = 'args=(); for arg; do args+=("${arg:1}"); done; set -- "${args[@]}"; '


def _has_control_characters(argument: str) -> bool:
    return any(ord(character) < 0x20 or ord(character) == 0x7F for character in argument)


def zsh_launch(
    which: Resolver, item: LaunchItem, command: tuple[str, ...], *, prefix_empty: bool = False,
) -> tuple[tuple[str, ...], str | None]:
    shell = which("zsh")
    if shell is None:
        return (), "recorded Zsh shell unavailable"
    if not command:
        return (shell, "-i"), None
    if not command[0] or any(_has_control_characters(argument) for argument in command):
        return (), "command arguments unavailable"
    args = (str(item.cwd), *command)
    script = _ZSH_REPLAY
    if prefix_empty and "" in command:
        args = tuple("x" + arg for arg in args)
        script = _ZSH_UNPREFIX + script
    return (shell, "-f", "-c", script, shell, *args), None


def preflight(which: Resolver, item: LaunchItem) -> tuple[tuple[str, ...], str | None]:
    """Return the command to run (empty for a bare shell), or the reason the item is unavailable."""
    if (
        not item.cwd.is_absolute()
        or not item.cwd.is_dir()
        or any(char in str(item.cwd) for char in "\0\r\n")
    ):
        return (), "directory unavailable"
    native = getattr(item, "native_argv", None)
    if native is not None:
        command = tuple(native)
    elif item.approved_command is not None:
        try:
            command = tuple(shlex.split(item.approved_command))
        except ValueError:
            return (), "command arguments unavailable"
    else:
        return (), None
    if not command or not command[0] or any(char in arg for arg in command for char in "\0\r\n"):
        return (), "command arguments unavailable"
    executable = str(item.cwd / command[0]) if "/" in command[0] else command[0]
    if which(executable) is None:
        return (), "command executable unavailable"
    return command, None


def level_for(command: Sequence[str]) -> RestorationLevel:
    return RestorationLevel.RECONSTRUCTED if command else RestorationLevel.PARTIAL


def unavailable(item_id: str, reason: str) -> LaunchAction:
    return LaunchAction((item_id,), (), RestorationLevel.UNAVAILABLE, (reason,))


def all_unavailable(items: Sequence[LaunchItem]) -> tuple[LaunchAction, ...]:
    return tuple(unavailable(item.item_id, UNAVAILABLE_WARNING) for item in items)


def execute_actions(
    actions: Sequence[LaunchAction],
    run: Callable[[LaunchAction], subprocess.CompletedProcess[str]],
    *,
    foreground_launcher: bool = False,
) -> tuple[Outcome, ...]:
    """Return one ordered outcome per item.

    ``foreground_launcher`` is for terminals whose launcher process stays alive
    while the window is open: a timeout then cannot be confirmed either way, so
    it is UNCERTAIN instead of a retryable FAILURE (a retry would open a second
    window).
    """
    outcomes: list[Outcome] = []
    for action in actions:
        if not action.argv:
            message = next(iter(action.warnings), UNAVAILABLE_WARNING)
            outcomes.extend(Outcome(i, OutcomeKind.SKIP, f"{i}: {message}") for i in action.item_ids)
            continue
        try:
            result = run(action)
        except FileNotFoundError:
            outcomes.extend(Outcome(i, OutcomeKind.SKIP, f"{i}: terminal unavailable") for i in action.item_ids)
            continue
        except subprocess.TimeoutExpired:
            kind, message = (
                (OutcomeKind.UNCERTAIN, "terminal did not confirm the launch. Outcome uncertain.")
                if foreground_launcher
                else (OutcomeKind.FAILURE, "terminal launch timed out; retryable")
            )
            outcomes.extend(Outcome(i, kind, f"{i}: {message}") for i in action.item_ids)
            continue
        except OSError:
            outcomes.extend(
                Outcome(i, OutcomeKind.FAILURE, f"{i}: could not start terminal executable") for i in action.item_ids
            )
            continue
        ok = result.returncode == 0
        message = "terminal launch succeeded" if ok else f"terminal launch failed with status {result.returncode}"
        outcomes.extend(
            Outcome(i, OutcomeKind.SUCCESS if ok else OutcomeKind.FAILURE, f"{i}: {message}")
            for i in action.item_ids
        )
    return tuple(outcomes)


def execute_foreground_actions(
    actions: Sequence[LaunchAction],
    run: Callable[[LaunchAction], subprocess.CompletedProcess[str]],
) -> tuple[Outcome, ...]:
    """Observe independent window launches concurrently, with bounded fan-out."""
    def execute_one(action: LaunchAction) -> tuple[Outcome, ...]:
        return execute_actions((action,), run, foreground_launcher=True)

    with ThreadPoolExecutor(max_workers=_FOREGROUND_LAUNCH_WORKERS) as executor:
        return tuple(outcome for outcomes in executor.map(execute_one, actions) for outcome in outcomes)


def run_foreground_launcher(
    argv: Sequence[str], timeout: float, runner: Runner | None
) -> subprocess.CompletedProcess[str]:
    """Start a launcher that stays in the foreground while its window is open.

    ``subprocess.run`` kills the child when the timeout expires, which would
    close the window that was just opened. Here a launcher still running after
    the timeout is left alone and ``TimeoutExpired`` is raised.
    """
    if runner is not None:
        return runner(argv, timeout=timeout)
    process = subprocess.Popen(
        argv,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return subprocess.CompletedProcess(argv, process.wait(timeout=timeout), "", "")

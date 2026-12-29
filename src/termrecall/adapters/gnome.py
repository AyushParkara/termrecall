# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import os
import re
import shlex
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from termrecall.adapters._launch import zsh_launch
from termrecall.adapters.base import (
    AdapterCapabilities,
    LaunchAction,
    LaunchItem,
    _CAPTURE_STARTUP,
    _COMMAND_WRAPPER,
    _native_agent,
    group_tabs,
)
from termrecall.lifecycle_integrations import bash_capture_enabled as _bash_capture_enabled
from termrecall.model import Outcome, OutcomeKind, RestorationLevel
from termrecall.tabmeta import sanitize_profile, sanitize_title

_UNAVAILABLE_WARNING = "terminal executable unavailable"
_SEPARATE_WINDOWS_WARNING = "window targeting unavailable. Opening separate windows."
_PRINT_ENVIRONMENT = "--print-environment"
_SERVICE = "GNOME_TERMINAL_SERVICE"
_SCREEN = "GNOME_TERMINAL_SCREEN"


# VTE can fall back when its initial chdir fails after preflight. Check the
# requested directory again before starting a native resume.
# The agent runs as a child (not ``exec``), so the tab stays open at a shell in
# that directory after the agent exits; see ``_COMMAND_WRAPPER``.
_NATIVE_WRAPPER = 'cd -- "$1" || exit; shift; ' + _COMMAND_WRAPPER
# GNOME Terminal launch must return promptly so restore requests cannot hang forever.
DEFAULT_LAUNCH_TIMEOUT = 10.0

Runner = Callable[..., subprocess.CompletedProcess[str]]
Resolver = Callable[[str], str | None]


@dataclass(frozen=True, slots=True)
class _GnomeLaunchAction(LaunchAction):
    targets_window: bool
    environment: tuple[tuple[str, str], ...] = ()


class GnomeTerminalAdapter:
    supports_native_argv = True

    def __init__(
        self,
        which: Resolver,
        runner: Runner | None = None,
        *,
        launch_timeout: float = DEFAULT_LAUNCH_TIMEOUT,
    ) -> None:
        if launch_timeout <= 0:
            raise ValueError("launch timeout must be positive")
        self._which = which
        self._runner = runner
        self._launch_timeout = launch_timeout

    def detect(self) -> bool:
        return self._which("gnome-terminal") is not None

    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            tabs=True,
            directories=True,
            windows=True,
            panes=False,
            scrollback=False,
            command_launch=True,
            deterministic_grouping=True,
        )

    def plan(self, items: Sequence[LaunchItem]) -> Sequence[LaunchAction]:
        executable = self._which("gnome-terminal")
        if executable is None:
            return tuple(
                LaunchAction((item.item_id,), (), RestorationLevel.UNAVAILABLE, (_UNAVAILABLE_WARNING,))
                for item in items
            )
        actions: dict[int, LaunchAction] = {}
        tabs: dict[int, tuple[str, ...]] = {}
        capture_enabled = any(item.native_argv and item.shell_kind != "zsh" for item in items) and _bash_capture_enabled()
        for position, item in enumerate(items):
            command, error = self._preflight(item, capture_enabled)
            if error:
                actions[position] = LaunchAction((item.item_id,), (), RestorationLevel.UNAVAILABLE, (error,))
                continue
            tabs[position] = command

        supports_tabs, supports_report = (True, True)
        if len(tabs) > 1:
            supports_tabs, supports_report = self._batch_options(executable)
        separate = not (supports_tabs and supports_report)
        windows = group_tabs(items, tabs)
        skipped = tuple(actions.values())
        for window in windows:
            for index, position in enumerate(window):
                item, command = items[position], tabs[position]
                targets_window = index > 0 and not separate
                argv = [executable]
                if supports_report:
                    argv.append(_PRINT_ENVIRONMENT)
                argv.extend(("--tab" if targets_window else "--window", "--working-directory", str(item.cwd)))
                environment: list[tuple[str, str]] = []
                if title := sanitize_title(item.title):
                    argv.append(f"--title={title}")
                    environment.append(("TERMRECALL_RESTORE_TITLE", title))
                if profile := sanitize_profile(item.gnome_profile):
                    argv.append(f"--profile={profile}")
                    environment.append(("TERMRECALL_RESTORE_PROFILE", profile))
                if command:
                    argv.extend(("--", *command))
                actions[position] = _GnomeLaunchAction(
                    (item.item_id,), tuple(argv),
                    RestorationLevel.RECONSTRUCTED if command and (item.native_argv is not None or item.approved_command is not None) else RestorationLevel.PARTIAL,
                    (_SEPARATE_WINDOWS_WARNING,) if separate else (), targets_window, tuple(environment),
                )
        if any(item.placement is not None for item in items):
            return (*skipped, *(actions[position] for window in windows for position in window))
        return tuple(actions[position] for position in range(len(items)))

    def _preflight(self, item: LaunchItem, capture_enabled: bool) -> tuple[tuple[str, ...], str | None]:
        if not item.cwd.is_absolute() or not item.cwd.is_dir():
            return (), "directory unavailable"
        if item.native_argv is None and item.approved_command is None:
            if item.shell_kind == "zsh":
                return zsh_launch(self._which, item, (), adapter="gnome-terminal")
            return (), None
        if item.native_argv is not None:
            command = item.native_argv
        else:
            try:
                command = tuple(shlex.split(item.approved_command or ""))
            except ValueError:
                return (), "command arguments unavailable"
        if not command or not command[0] or any("\0" in arg for arg in command):
            return (), "command arguments unavailable"
        executable = str(item.cwd / command[0]) if "/" in command[0] else command[0]
        if self._which(executable) is None:
            return (), "command executable unavailable"
        if item.shell_kind == "zsh":
            return zsh_launch(self._which, item, command, adapter="gnome-terminal")
        if item.native_argv is not None and capture_enabled and (tool := _native_agent(command)):
            command = ("bash", "--noprofile", "--rcfile", str(_CAPTURE_STARTUP), "-is", "--",
                       str(item.cwd), tool, *command)
        elif item.native_argv is not None:
            command = ("bash", "-c", _NATIVE_WRAPPER, "bash", str(item.cwd), *command)
        else:
            command = ("bash", "-c", _COMMAND_WRAPPER, "bash", *command)
        return command, None

    def _batch_options(self, executable: str) -> tuple[bool, bool]:
        try:
            help_result = self._run((executable, "--help-all"))
        except (OSError, subprocess.TimeoutExpired):
            return True, True
        # An inconclusive probe should not change where the tabs will open.
        if help_result.returncode != 0 or not help_result.stdout:
            return True, True
        options = help_result.stdout.split()
        return "--tab" in options, _PRINT_ENVIRONMENT in options

    def execute(
        self, actions: Sequence[LaunchAction], attempt_id: str
    ) -> Sequence[Outcome]:
        del attempt_id
        outcomes: list[Outcome] = []
        window: dict[str, str] | None = None
        for action in actions:
            targets_window = isinstance(action, _GnomeLaunchAction) and action.targets_window
            if isinstance(action, _GnomeLaunchAction) and not targets_window:
                window = None
            if targets_window and window is None:
                kind, message = OutcomeKind.SKIP, "could not identify the target window"
            else:
                target = window if targets_window else None
                kind, message, receipt = self._launch(action, target)
                if receipt is not None and target is not None and receipt[_SERVICE] != target[_SERVICE]:
                    kind, message = OutcomeKind.UNCERTAIN, "terminal service changed. Tab placement uncertain."
                    window = None
                elif receipt is not None:
                    # GNOME interprets this reported screen as a window target
                    # for the next single `--tab` invocation. Multi-tab argv in
                    # GNOME 3.52 leaves later tabs' wait field uninitialized.
                    window = receipt
            outcomes.extend(Outcome(item_id, kind, message) for item_id in action.item_ids)
        return tuple(outcomes)

    def _launch(
        self, action: LaunchAction, target: dict[str, str] | None,
    ) -> tuple[OutcomeKind, str, dict[str, str] | None]:
        if not action.argv:
            return OutcomeKind.SKIP, next(iter(action.warnings), _UNAVAILABLE_WARNING), None
        try:
            extra = dict(action.environment) if isinstance(action, _GnomeLaunchAction) else {}
            result = self._run(action.argv, target=target, extra=extra)
        except FileNotFoundError:
            return OutcomeKind.SKIP, _UNAVAILABLE_WARNING, None
        except subprocess.TimeoutExpired:
            return OutcomeKind.UNCERTAIN, "terminal launch timed out. Tab outcome uncertain.", None
        except OSError:
            return OutcomeKind.FAILURE, "could not start terminal executable", None

        report = dict(line.split("=", 1) for line in (result.stdout or "").splitlines() if "=" in line)
        service, screen = report.get(_SERVICE, ""), report.get(_SCREEN, "")
        separate = _SEPARATE_WINDOWS_WARNING in action.warnings
        if re.fullmatch(r":[0-9]+\.[0-9]+", service) and re.fullmatch(r"/org/gnome/Terminal/screen/[A-Za-z0-9_]+", screen):
            message = "tab opened in a separate window" if separate else "tab opened"
            return OutcomeKind.SUCCESS, message, {_SERVICE: service, _SCREEN: screen}
        if result.returncode == 0:
            place = "separate window" if separate else "tab"
            return OutcomeKind.UNCERTAIN, f"terminal did not confirm the {place}. Tab outcome uncertain.", None
        return OutcomeKind.FAILURE, f"terminal launch failed with status {result.returncode}", None

    def _run(
        self, argv: Sequence[str], *, target: dict[str, str] | None = None,
        extra: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        environment = {"env": os.environ | (target or {}) | (extra or {})} if target is not None or extra else {}
        if self._runner is not None:
            return self._runner(argv, timeout=self._launch_timeout, **environment)
        return subprocess.run(
            argv,
            shell=False,
            text=True,
            capture_output=True,
            timeout=self._launch_timeout,
            **environment,
        )

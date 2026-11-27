# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import os
import re
import shlex
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from termrecall.adapters.base import (
    AdapterCapabilities,
    LaunchAction,
    LaunchItem,
    _COMMAND_WRAPPER,
)
from termrecall.installer_contract import MAX_PAYLOAD_BYTES, manifest_from_bytes
from termrecall.lifecycle_fs import ConcurrentLifecycleChange, UnsafeLifecyclePath, capture_before
from termrecall.paths import resolve_lifecycle_paths_from_env
from termrecall.model import Outcome, OutcomeKind, RestorationLevel

_UNAVAILABLE_WARNING = "terminal executable unavailable"
_SEPARATE_WINDOWS_WARNING = "window targeting unavailable. Opening separate windows."
_PRINT_ENVIRONMENT = "--print-environment"
_SERVICE = "GNOME_TERMINAL_SERVICE"
_SCREEN = "GNOME_TERMINAL_SCREEN"
# VTE can fall back when its initial chdir fails after preflight. Check the
# requested directory again before starting a native resume.
_NATIVE_WRAPPER = 'cd -- "$1" || exit; shift; exec -- "$@"'
# GNOME Terminal launch must return promptly so restore requests cannot hang forever.
DEFAULT_LAUNCH_TIMEOUT = 10.0

Runner = Callable[..., subprocess.CompletedProcess[str]]
Resolver = Callable[[str], str | None]


_CAPTURE_STARTUP = Path(__file__).resolve().parents[1] / "data" / "bash" / "resume.bash"


def _bash_capture_enabled() -> bool:
    """Use the installed Bash opt-in for native tabs opened by a service or CLI."""
    try:
        paths = resolve_lifecycle_paths_from_env(os.environ)
        uid = os.getuid()
        raw = capture_before(paths.manifest, uid, max_bytes=MAX_PAYLOAD_BYTES).content
        return bool(raw and manifest_from_bytes(raw, paths, uid).bash_enabled)
    except (OSError, TypeError, ValueError, RuntimeError, UnsafeLifecyclePath, ConcurrentLifecycleChange):
        return False


def _native_agent(argv: tuple[str, ...]) -> str:
    """Identify the explicit agent in the native resume forms we construct."""
    if argv[0] in {"pi", "codex", "opencode", "hermes"}:
        return argv[0]
    if len(argv) >= 3 and argv[0] == "env":
        store_var = {"codex": "CODEX_HOME", "opencode": "XDG_DATA_HOME", "hermes": "HERMES_HOME"}.get(argv[2])
        if store_var and argv[1].startswith(store_var + "="):
            return argv[2]
    return ""


@dataclass(frozen=True, slots=True)
class _GnomeLaunchAction(LaunchAction):
    targets_window: bool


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
        tabs: list[tuple[int, LaunchItem, tuple[str, ...]]] = []
        capture_enabled = any(item.native_argv for item in items) and _bash_capture_enabled()
        for position, item in enumerate(items):
            command, error = self._preflight(item, capture_enabled)
            if error:
                actions[position] = LaunchAction((item.item_id,), (), RestorationLevel.UNAVAILABLE, (error,))
                continue
            tabs.append((position, item, command))

        supports_tabs, supports_report = (True, True)
        if len(tabs) > 1:
            supports_tabs, supports_report = self._batch_options(executable)
        separate = not (supports_tabs and supports_report)
        for index, (position, item, command) in enumerate(tabs):
            targets_window = index > 0 and not separate
            argv = [executable]
            if supports_report:
                argv.append(_PRINT_ENVIRONMENT)
            argv.extend(("--tab" if targets_window else "--window", "--working-directory", str(item.cwd)))
            if command:
                argv.extend(("--", *command))
            actions[position] = _GnomeLaunchAction(
                (item.item_id,), tuple(argv),
                RestorationLevel.RECONSTRUCTED if command else RestorationLevel.PARTIAL,
                (_SEPARATE_WINDOWS_WARNING,) if separate else (), targets_window,
            )
        return tuple(actions[position] for position in range(len(items)))

    def _preflight(self, item: LaunchItem, capture_enabled: bool) -> tuple[tuple[str, ...], str | None]:
        if not item.cwd.is_absolute() or not item.cwd.is_dir():
            return (), "directory unavailable"
        if item.native_argv is None and item.approved_command is None:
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
            result = self._run(action.argv, target=target)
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
    ) -> subprocess.CompletedProcess[str]:
        environment = {"env": os.environ | target} if target is not None else {}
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

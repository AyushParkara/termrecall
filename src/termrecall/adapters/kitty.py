# SPDX-License-Identifier: GPL-3.0-or-later

"""Kitty adapter (verified on kitty 0.32.2, X11, with other kitty windows open).

All launchable items open as tabs of ONE new OS window, described by a kitty
session read from stdin (`--session -`), so no file is left behind. `--detach`
is required: without it the `kitty` process stays in the foreground while the
window is open, and `subprocess.run` would kill the window when the timeout
expires.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from termrecall.adapters._launch import (
    all_unavailable,
    execute_actions,
    level_for,
    preflight,
    unavailable,
)
from termrecall.adapters.base import (
    AdapterCapabilities,
    LaunchAction,
    LaunchItem,
    _COMMAND_WRAPPER,
)
from termrecall.model import Outcome, RestorationLevel

# Kitty launch must return promptly so restore requests cannot hang forever.
DEFAULT_LAUNCH_TIMEOUT = 10.0

Runner = Callable[..., subprocess.CompletedProcess[str]]
Resolver = Callable[[str], str | None]


def _shell_escape(token: str) -> str:
    return "'" + token.replace("'", "'\\''") + "'"


def _session_directory(path: str) -> str:
    # Kitty expands $VAR in session lines (`$$` is a literal dollar) and strips
    # surrounding whitespace.
    return path.replace("$", "$$")


@dataclass(frozen=True, slots=True)
class _KittyLaunchAction(LaunchAction):
    session: str


class KittyAdapter:
    name = "kitty"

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
        return self._which("kitty") is not None

    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            tabs=True,
            directories=True,
            windows=False,
            panes=False,
            scrollback=False,
            command_launch=True,
            deterministic_grouping=True,
        )

    def plan(self, items: Sequence[LaunchItem]) -> Sequence[LaunchAction]:
        executable = self._which("kitty")
        if executable is None:
            return all_unavailable(items)
        actions: dict[int, LaunchAction] = {}
        lines: list[str] = []
        item_ids: list[str] = []
        levels: list[RestorationLevel] = []
        first_position: int | None = None
        for position, item in enumerate(items):
            command, error = preflight(self._which, item)
            if not error and str(item.cwd) != str(item.cwd).strip():
                error = "directory unavailable"
            if error:
                actions[position] = unavailable(item.item_id, error)
                continue
            if first_position is None:
                first_position = position
            lines += ("new_tab", f"cd {_session_directory(str(item.cwd))}")
            if command:
                tokens = ("bash", "-c", _COMMAND_WRAPPER, "bash", *command)
                lines.append("launch " + " ".join(_shell_escape(token) for token in tokens))
            item_ids.append(item.item_id)
            levels.append(level_for(command))
        if first_position is not None:
            level = RestorationLevel.RECONSTRUCTED if RestorationLevel.RECONSTRUCTED in levels else RestorationLevel.PARTIAL
            actions[first_position] = _KittyLaunchAction(
                tuple(item_ids), (executable, "--detach", "--session", "-"), level, (), "\n".join(lines) + "\n",
            )
        return tuple(actions[position] for position in sorted(actions))

    def execute(
        self, actions: Sequence[LaunchAction], attempt_id: str
    ) -> Sequence[Outcome]:
        del attempt_id
        return execute_actions(actions, self._run)

    def _run(self, action: LaunchAction) -> subprocess.CompletedProcess[str]:
        session = action.session if isinstance(action, _KittyLaunchAction) else ""
        if self._runner is not None:
            return self._runner(action.argv, timeout=self._launch_timeout, input=session)
        return subprocess.run(
            action.argv,
            shell=False,
            text=True,
            capture_output=True,
            timeout=self._launch_timeout,
            input=session,
        )

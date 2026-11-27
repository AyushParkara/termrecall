# SPDX-License-Identifier: GPL-3.0-or-later

"""XFCE4 Terminal adapter.

Not verified on a real desktop (xfce4-terminal was not installed when this was
written); argv follows the documented CLI: `--window` starts a window, `--tab`
adds a tab to the last specified window, and `--command=CMD` is a per-tab option
(`-x` would swallow every later option, including the next `--tab`).
"""

from __future__ import annotations

import shlex
import subprocess
from collections.abc import Callable, Sequence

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

# XFCE4 Terminal launch must return promptly so restore requests cannot hang forever.
DEFAULT_LAUNCH_TIMEOUT = 10.0

Runner = Callable[..., subprocess.CompletedProcess[str]]
Resolver = Callable[[str], str | None]


class Xfce4TerminalAdapter:
    name = "xfce4-terminal"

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
        return self._which("xfce4-terminal") is not None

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
        executable = self._which("xfce4-terminal")
        if executable is None:
            return all_unavailable(items)
        # One new window, one tab per launchable item. The first launchable item
        # always starts the window so an already-open window is never reused.
        actions: dict[int, LaunchAction] = {}
        argv: list[str] = [executable]
        item_ids: list[str] = []
        levels: list[RestorationLevel] = []
        first_position: int | None = None
        for position, item in enumerate(items):
            command, error = preflight(self._which, item)
            if error:
                actions[position] = unavailable(item.item_id, error)
                continue
            if first_position is None:
                first_position = position
            argv += ("--tab" if item_ids else "--window", f"--working-directory={item.cwd}")
            if command:
                argv.append("--command=" + shlex.join(("bash", "-c", _COMMAND_WRAPPER, "bash", *command)))
            item_ids.append(item.item_id)
            levels.append(level_for(command))
        if first_position is not None:
            level = RestorationLevel.RECONSTRUCTED if RestorationLevel.RECONSTRUCTED in levels else RestorationLevel.PARTIAL
            actions[first_position] = LaunchAction(tuple(item_ids), tuple(argv), level, ())
        return tuple(actions[position] for position in sorted(actions))

    def execute(
        self, actions: Sequence[LaunchAction], attempt_id: str
    ) -> Sequence[Outcome]:
        del attempt_id
        return execute_actions(actions, lambda action: self._run(action.argv))

    def _run(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        if self._runner is not None:
            return self._runner(argv, timeout=self._launch_timeout)
        return subprocess.run(
            argv,
            shell=False,
            text=True,
            capture_output=True,
            timeout=self._launch_timeout,
        )

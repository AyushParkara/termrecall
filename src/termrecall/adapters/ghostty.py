# SPDX-License-Identifier: GPL-3.0-or-later

"""Ghostty adapter.

Not verified on a real desktop (ghostty was not installed when this was written).
Ghostty has no CLI to add a tab to a window, so each item opens its own window.
The `ghostty` launcher is the application process and stays running while the
window is open, so it is never killed on timeout and a still-running launcher is
reported as UNCERTAIN, not as a retryable failure.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Sequence

from termrecall.adapters._launch import (
    all_unavailable,
    execute_actions,
    level_for,
    preflight,
    run_foreground_launcher,
    unavailable,
)
from termrecall.adapters.base import (
    AdapterCapabilities,
    LaunchAction,
    LaunchItem,
    _COMMAND_WRAPPER,
)
from termrecall.model import Outcome

_GHOSTTY_MULTIWINDOW_NOTE = "ghostty: opened in separate windows (no CLI multi-tab)"
DEFAULT_LAUNCH_TIMEOUT = 10.0

Runner = Callable[..., subprocess.CompletedProcess[str]]
Resolver = Callable[[str], str | None]


class GhosttyAdapter:
    name = "ghostty"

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
        return self._which("ghostty") is not None

    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(
            tabs=False,
            directories=True,
            windows=False,
            panes=False,
            scrollback=False,
            command_launch=True,
            deterministic_grouping=False,
        )

    def plan(self, items: Sequence[LaunchItem]) -> Sequence[LaunchAction]:
        executable = self._which("ghostty")
        if executable is None:
            return all_unavailable(items)
        actions: list[LaunchAction] = []
        for item in items:
            command, error = preflight(self._which, item)
            if error:
                actions.append(unavailable(item.item_id, error))
                continue
            argv: tuple[str, ...] = (executable, f"--working-directory={item.cwd}")
            if command:
                argv += ("-e", "bash", "-c", _COMMAND_WRAPPER, "bash", *command)
            note = (_GHOSTTY_MULTIWINDOW_NOTE,) if len(items) > 1 else ()
            actions.append(LaunchAction((item.item_id,), argv, level_for(command), note))
        return tuple(actions)

    def execute(
        self, actions: Sequence[LaunchAction], attempt_id: str
    ) -> Sequence[Outcome]:
        del attempt_id
        return execute_actions(actions, lambda action: self._run(action.argv), foreground_launcher=True)

    def _run(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return run_foreground_launcher(argv, self._launch_timeout, self._runner)

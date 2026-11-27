# SPDX-License-Identifier: GPL-3.0-or-later

"""Konsole adapter.

Not verified on a real desktop (konsole was not installed when this was written).
Konsole's `-e` takes every remaining argument as the command, so one invocation
cannot describe several tabs with their own commands, and `--new-tab` joins an
already-running window rather than a window this restore created. Each item is
therefore launched as its own window; no grouping is claimed.
"""

from __future__ import annotations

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
from termrecall.model import Outcome

_SEPARATE_WINDOWS_WARNING = "konsole: opened in separate windows (no verified multi-tab launch)"
# Konsole launch must return promptly so restore requests cannot hang forever.
DEFAULT_LAUNCH_TIMEOUT = 10.0

Runner = Callable[..., subprocess.CompletedProcess[str]]
Resolver = Callable[[str], str | None]


class KonsoleAdapter:
    name = "konsole"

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
        return self._which("konsole") is not None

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
        executable = self._which("konsole")
        if executable is None:
            return all_unavailable(items)
        actions: list[LaunchAction] = []
        for item in items:
            command, error = preflight(self._which, item)
            if error:
                actions.append(unavailable(item.item_id, error))
                continue
            argv: tuple[str, ...] = (executable, "--workdir", str(item.cwd))
            if command:
                argv += ("-e", "bash", "-c", _COMMAND_WRAPPER, "bash", *command)
            note = (_SEPARATE_WINDOWS_WARNING,) if len(items) > 1 else ()
            actions.append(LaunchAction((item.item_id,), argv, level_for(command), note))
        return tuple(actions)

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

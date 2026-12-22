# SPDX-License-Identifier: GPL-3.0-or-later

"""Launch reviewed history items in individual Alacritty windows."""

from collections.abc import Sequence

from termrecall.adapters._launch import (
    FOREGROUND_LAUNCH_TIMEOUT,
    Resolver,
    Runner,
    all_unavailable,
    execute_foreground_actions,
    level_for,
    preflight,
    run_foreground_launcher,
    unavailable,
)
from termrecall.adapters.base import AdapterCapabilities, LaunchAction, LaunchItem
from termrecall.model import Outcome


class AlacrittyAdapter:
    name = "alacritty"
    supports_native_argv = True

    def __init__(self, which: Resolver, runner: Runner | None = None) -> None:
        self._which = which
        self._runner = runner

    def detect(self) -> bool:
        return self._which(self.name) is not None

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
        executable = self._which(self.name)
        if executable is None:
            return all_unavailable(items)
        actions: list[LaunchAction] = []
        for item in items:
            if item.approved_command is not None:
                actions.append(unavailable(item.item_id, "command requires native arguments"))
                continue
            command, error = preflight(self._which, item)
            if error:
                actions.append(unavailable(item.item_id, error))
                continue
            argv = (executable, "--working-directory", str(item.cwd))
            if command:
                argv += ("-e", *command)
            actions.append(LaunchAction((item.item_id,), argv, level_for(command), ()))
        return tuple(actions)

    def execute(self, actions: Sequence[LaunchAction], attempt_id: str) -> Sequence[Outcome]:
        del attempt_id
        return execute_foreground_actions(
            actions,
            lambda action: run_foreground_launcher(action.argv, FOREGROUND_LAUNCH_TIMEOUT, self._runner),
        )

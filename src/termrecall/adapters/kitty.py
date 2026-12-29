# SPDX-License-Identifier: GPL-3.0-or-later

"""Kitty adapter (verified on kitty 0.32.2, X11, with other kitty windows open).

Launchable items open as tabs in a Kitty session read from stdin
(`--session -`), grouped by saved window when available. `--detach`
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
    zsh_launch,
)
from termrecall.adapters.base import (
    AdapterCapabilities,
    LaunchAction,
    LaunchItem,
    _CAPTURE_STARTUP,
    _COMMAND_WRAPPER,
    _native_agent,
    group_tabs,
)
from termrecall.model import Outcome, RestorationLevel
from termrecall.lifecycle_integrations import bash_capture_enabled

# Kitty launch must return promptly so restore requests cannot hang forever.
DEFAULT_LAUNCH_TIMEOUT = 10.0

# Kitty 0.32 drops empty quoted arguments from session files. When needed,
# prefix each token and remove that prefix inside the fixed Bash wrapper.
_PREFIXED_COMMAND_WRAPPER = (
    'args=(); for arg; do args+=("${arg:1}"); done; set -- "${args[@]}"; '
    + _COMMAND_WRAPPER
)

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
        return self._which("kitty") is not None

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
        executable = self._which("kitty")
        if executable is None:
            return all_unavailable(items)
        actions: dict[int, LaunchAction] = {}
        tabs: dict[int, tuple[str, ...]] = {}
        item_ids: list[str] = []
        levels: list[RestorationLevel] = []
        first_position: int | None = None
        for position, item in enumerate(items):
            command, error = preflight(self._which, item)
            if not error and str(item.cwd) != str(item.cwd).strip():
                error = "directory unavailable"
            zsh_tokens = ()
            if not error and item.shell_kind == "zsh":
                zsh_tokens, error = zsh_launch(self._which, item, command, adapter="kitty", prefix_empty=True)
                if not error and any(token.splitlines() != [token] for token in zsh_tokens):
                    error = "command arguments unavailable"
            if error:
                actions[position] = unavailable(item.item_id, error)
                continue
            if first_position is None:
                first_position = position
            tab_lines = ["new_tab", f"cd {_session_directory(str(item.cwd))}"]
            if zsh_tokens:
                tab_lines.append("launch " + " ".join(_shell_escape(token) for token in zsh_tokens))
            elif command:
                if (item.native_argv is not None and (tool := _native_agent(command))
                        and "" not in command and bash_capture_enabled()):
                    tokens = ("bash", "--noprofile", "--rcfile", str(_CAPTURE_STARTUP),
                              "-is", "--", str(item.cwd), tool, *command)
                elif "" in command:
                    tokens = ("bash", "-c", _PREFIXED_COMMAND_WRAPPER, "bash", *("x" + arg for arg in command))
                else:
                    tokens = ("bash", "-c", _COMMAND_WRAPPER, "bash", *command)
                tab_lines.append("launch " + " ".join(_shell_escape(token) for token in tokens))
            else:
                # Kitty removes an empty tab when it parses the next new_tab.
                tab_lines.append("launch")
            tabs[position] = tuple(tab_lines)
            item_ids.append(item.item_id)
            levels.append(level_for(command))
        if first_position is not None:
            sessions = [
                "\n".join(line for position in window for line in tabs[position])
                for window in group_tabs(items, tabs)
            ]
            level = RestorationLevel.RECONSTRUCTED if RestorationLevel.RECONSTRUCTED in levels else RestorationLevel.PARTIAL
            actions[first_position] = _KittyLaunchAction(
                tuple(item_ids), (executable, "--detach", "--session", "-"), level, (),
                "\nnew_os_window\n".join(sessions) + "\n",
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

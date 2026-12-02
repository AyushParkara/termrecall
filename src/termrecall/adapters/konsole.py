# SPDX-License-Identifier: GPL-3.0-or-later

"""Konsole adapter with private tab manifests for captured window groups."""

from __future__ import annotations

import re
import shlex
import subprocess
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from termrecall.adapters._launch import (
    FOREGROUND_LAUNCH_TIMEOUT,
    all_unavailable,
    execute_foreground_actions,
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
    group_tabs,
)
from termrecall.adapters.konsole_bus import window_sessions
from termrecall.model import Outcome, RestorationLevel

# Konsole expands unescaped $NAME in both arguments and the working directory.
_ENV_MACRO = re.compile(r"(?<!\\)\$[A-Z_]")
_SEPARATE_WINDOWS_WARNING = "konsole: opened in separate windows (tab layout unavailable)"
# Konsole launch must return promptly so restore requests cannot hang forever.
DEFAULT_LAUNCH_TIMEOUT = FOREGROUND_LAUNCH_TIMEOUT

Runner = Callable[..., subprocess.CompletedProcess[str]]
Resolver = Callable[[str], str | None]


@dataclass(frozen=True, slots=True)
class _KonsoleWindowAction(LaunchAction):
    tabs: tuple[tuple[str, tuple[str, ...]], ...]


def _tab_wrapper_started(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        with (Path("/proc") / str(pid) / "cmdline").open("rb") as stream:
            # The script interpreter starts as /bin/bash. Its final exec sets
            # argv[0] to bash, so the temporary script can now be removed.
            return stream.read(5) == b"bash\0"
    except OSError:
        return False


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
            tabs=True,
            directories=True,
            windows=True,
            panes=False,
            scrollback=False,
            command_launch=True,
            deterministic_grouping=True,
        )

    def plan(self, items: Sequence[LaunchItem]) -> Sequence[LaunchAction]:
        executable = self._which("konsole")
        if executable is None:
            return all_unavailable(items)
        actions: dict[int, LaunchAction] = {}
        commands: dict[int, tuple[str, ...]] = {}
        for position, item in enumerate(items):
            command, error = preflight(self._which, item)
            if error:
                actions[position] = unavailable(item.item_id, error)
                continue
            if any(_ENV_MACRO.search(value) for value in (str(item.cwd), *command)):
                actions[position] = unavailable(item.item_id, "Konsole would expand the saved path or arguments")
                continue
            commands[position] = command
        for window in group_tabs(items, commands):
            tabs = []
            if len(window) > 1 and items[window[0]].placement:
                for position in window:
                    directory = str(items[position].cwd)
                    command = commands[position]
                    if directory != directory.strip() or ";;" in directory:
                        tabs.clear()
                        break
                    tabs.append((directory, command))
            if tabs:
                level = RestorationLevel.RECONSTRUCTED if any(commands[i] for i in window) else RestorationLevel.PARTIAL
                actions[min(window)] = _KonsoleWindowAction(
                    tuple(items[i].item_id for i in window),
                    (executable, "--separate", "--tabs-from-file", "/proc/self/fd/0", "-e", "/bin/true"),
                    level, (), tuple(tabs),
                )
                continue
            for position in window:
                item, command = items[position], commands[position]
                argv = (executable, "--workdir", str(item.cwd))
                if command:
                    argv += ("-e", "bash", "-c", _COMMAND_WRAPPER, "bash", *command)
                note = (_SEPARATE_WINDOWS_WARNING,) if len(window) > 1 else ()
                actions[position] = LaunchAction((item.item_id,), argv, level_for(command), note)
        return tuple(actions[position] for position in sorted(actions))

    def execute(
        self, actions: Sequence[LaunchAction], attempt_id: str
    ) -> Sequence[Outcome]:
        del attempt_id
        return execute_foreground_actions(actions, self._run_action)

    def _run_action(self, action: LaunchAction) -> subprocess.CompletedProcess[str]:
        if not isinstance(action, _KonsoleWindowAction) or self._runner is not None:
            return self._run(action.argv)
        with tempfile.TemporaryDirectory(prefix="termrecall-konsole-", dir="/tmp") as stage:
            # The native manifest accepts an executable path but cannot round-trip argv.
            # Each generated script contains only the fixed wrapper and quoted approved tokens.
            lines = []
            for index, (directory, command) in enumerate(action.tabs):
                executable = Path(stage) / f"tab-{index}"
                argv = ("bash", "-c", _COMMAND_WRAPPER, "bash", *command) if command else ("bash", "-i")
                executable.write_text("#!/bin/bash\nexec " + shlex.join(argv) + "\n", encoding="utf-8")
                executable.chmod(0o700)
                lines.append(f"command: {executable};; workdir: {directory}")
            with tempfile.TemporaryFile() as manifest:
                manifest.write(("\n".join(lines) + "\n").encode("utf-8"))
                manifest.seek(0)
                process = subprocess.Popen(
                    action.argv, stdin=manifest, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, start_new_session=True,
                )
            deadline = time.monotonic() + self._launch_timeout
            while time.monotonic() < deadline:
                status = process.poll()
                if status is not None and status != 0:
                    return subprocess.CompletedProcess(action.argv, status, "", "")
                windows = window_sessions(process.pid, deadline=deadline)
                if len(windows) == 1:
                    children, = windows.values()
                    if len(children) == len(action.item_ids) and all(map(_tab_wrapper_started, children)):
                        return subprocess.CompletedProcess(action.argv, 0, "", "")
                time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
        raise subprocess.TimeoutExpired(action.argv, self._launch_timeout)

    def _run(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return run_foreground_launcher(argv, self._launch_timeout, self._runner)

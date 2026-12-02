# SPDX-License-Identifier: GPL-3.0-or-later

"""Ghostty adapter, using isolated application IDs for grouped tab restore."""

from __future__ import annotations

import re
import subprocess
import tempfile
import time
import uuid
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
from termrecall.model import Outcome, OutcomeKind, RestorationLevel

_GHOSTTY_MULTIWINDOW_NOTE = "ghostty: opened in separate windows (tab layout or +new-tab unavailable)"
_SURFACE_RECEIPT = 'printf "%s\\n" "${GHOSTTY_SURFACE_ID-}" > "$1"; shift; exec "$@"'
DEFAULT_LAUNCH_TIMEOUT = FOREGROUND_LAUNCH_TIMEOUT

Runner = Callable[..., subprocess.CompletedProcess[str]]
Resolver = Callable[[str], str | None]


@dataclass(frozen=True, slots=True)
class _GhosttyWindowAction(LaunchAction):
    application_id: str
    tab_argv: tuple[tuple[str, ...], ...]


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
        executable = self._which("ghostty")
        grouped = bool(executable and self._supports_new_tab(executable))
        return AdapterCapabilities(
            tabs=grouped,
            directories=True,
            windows=grouped,
            panes=False,
            scrollback=False,
            command_launch=True,
            deterministic_grouping=grouped,
        )

    def _supports_new_tab(self, executable: str) -> bool:
        if self._which("gdbus") is None:
            return False
        try:
            result = subprocess.run(
                (executable, "+help"), capture_output=True, text=True, timeout=self._launch_timeout,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return any(line.strip() == "+new-tab" for line in (result.stdout + "\n" + result.stderr).splitlines())

    def plan(self, items: Sequence[LaunchItem]) -> Sequence[LaunchAction]:
        executable = self._which("ghostty")
        if executable is None:
            return all_unavailable(items)
        actions: dict[int, LaunchAction] = {}
        ready: dict[int, tuple[tuple[str, ...], RestorationLevel]] = {}
        for position, item in enumerate(items):
            command, error = preflight(self._which, item)
            if error:
                actions[position] = unavailable(item.item_id, error)
                continue
            argv: tuple[str, ...] = (f"--working-directory={item.cwd}",)
            if command:
                argv += ("-e", "bash", "-c", _COMMAND_WRAPPER, "bash", *command)
            ready[position] = (argv, level_for(command))
        windows = group_tabs(items, ready)
        grouped = any(len(window) > 1 and items[window[0]].placement for window in windows)
        supports_tabs = grouped and self._supports_new_tab(executable)
        for window in windows:
            lead = window[0]
            if supports_tabs and len(window) > 1 and items[lead].placement:
                application_id = "com.mitchellh.ghostty.termrecall.w" + uuid.uuid4().hex
                selector = f"--class={application_id}"
                level = RestorationLevel.RECONSTRUCTED if any(
                    ready[i][1] is RestorationLevel.RECONSTRUCTED for i in window
                ) else RestorationLevel.PARTIAL
                # Ghostty's direct -e option disables single-instance mode.
                # Start an empty named instance before sending the window and tab requests.
                actions[min(window)] = _GhosttyWindowAction(
                    tuple(items[i].item_id for i in window),
                    (executable, selector, "--gtk-single-instance=true", "--initial-window=false",
                     "--quit-after-last-window-closed=true", "--quit-after-last-window-closed-delay=",
                     "--window-new-tab-position=end"),
                    level, (), application_id,
                    (
                        (executable, "+new-window", selector, *ready[lead][0]),
                        *((executable, "+new-tab", selector, "--surface-id=0", *ready[i][0]) for i in window[1:]),
                    ),
                )
                continue
            for position in window:
                argv, level = ready[position]
                note = (_GHOSTTY_MULTIWINDOW_NOTE,) if len(window) > 1 else ()
                actions[position] = LaunchAction((items[position].item_id,), (executable, *argv), level, note)
        return tuple(actions[position] for position in sorted(actions))

    def execute(
        self, actions: Sequence[LaunchAction], attempt_id: str
    ) -> Sequence[Outcome]:
        del attempt_id
        ordinary = tuple(action for action in actions if not isinstance(action, _GhosttyWindowAction))
        results = {
            outcome.item_id: outcome
            for outcome in execute_foreground_actions(ordinary, lambda action: self._run(action.argv))
        }
        for action in actions:
            if isinstance(action, _GhosttyWindowAction):
                results.update((outcome.item_id, outcome) for outcome in self._open_window(action))
        return tuple(results[item_id] for action in actions for item_id in action.item_ids)

    def _open_window(self, action: _GhosttyWindowAction) -> tuple[Outcome, ...]:
        gdbus = self._which("gdbus")
        if not gdbus:
            return tuple(Outcome(item_id, OutcomeKind.SKIP, "session bus unavailable") for item_id in action.item_ids)
        try:
            process = subprocess.Popen(
                action.argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, start_new_session=True,
            )
        except OSError:
            return tuple(Outcome(item_id, OutcomeKind.FAILURE, "could not start Ghostty") for item_id in action.item_ids)
        try:
            ready = subprocess.run(
                (gdbus, "wait", "--session", action.application_id),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=self._launch_timeout,
            ).returncode == 0 and process.poll() is None
        except (OSError, subprocess.SubprocessError):
            ready = False
        if not ready:
            process.terminate()
            return tuple(Outcome(item_id, OutcomeKind.SKIP, "Ghostty instance unavailable") for item_id in action.item_ids)
        lead, *tabs = action.item_ids
        first, *requests = action.tab_argv
        with tempfile.TemporaryDirectory(prefix="termrecall-ghostty-") as stage:
            receipt = Path(stage) / "surface"
            if "-e" in first:
                split = first.index("-e")
                command, first = first[split + 1:], first[:split]
            else:
                command = ("bash", "-i")
            outcome = self._send(
                lead, (*first, "-e", "bash", "-c", _SURFACE_RECEIPT, "bash", str(receipt), *command),
                "window opened",
            )
            surface = self._await_surface(receipt, process) if outcome.kind is OutcomeKind.SUCCESS else None
        if outcome.kind is OutcomeKind.FAILURE:
            process.terminate()
        if surface is None:
            return (outcome, *(Outcome(item_id, OutcomeKind.SKIP, "Ghostty tab target unavailable") for item_id in tabs))
        outcomes = [outcome]
        confirmed_order = True
        for item_id, argv in zip(tabs, requests, strict=True):
            if not confirmed_order:
                outcomes.append(Outcome(item_id, OutcomeKind.SKIP, "prior tab placement uncertain"))
                continue
            result = self._send(item_id, (*argv[:3], f"--surface-id={surface}", *argv[4:]), "tab opened")
            outcomes.append(result)
            confirmed_order = result.kind is not OutcomeKind.UNCERTAIN
        return tuple(outcomes)

    def _await_surface(self, receipt: Path, process: subprocess.Popen) -> str | None:
        deadline = time.monotonic() + self._launch_timeout
        while process.poll() is None and time.monotonic() < deadline:
            try:
                with receipt.open("r", encoding="ascii") as stream:
                    surface = stream.read(21).strip()
                if re.fullmatch(r"0x[0-9a-f]{16}", surface) and int(surface, 16):
                    return surface
            except (OSError, UnicodeError):
                pass
            time.sleep(0.025)
        return None

    def _send(self, item_id: str, argv: Sequence[str], opened: str) -> Outcome:
        try:
            result = subprocess.run(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=self._launch_timeout,
            )
        except (OSError, subprocess.SubprocessError):
            return Outcome(item_id, OutcomeKind.UNCERTAIN, "could not confirm Ghostty launch")
        if result.returncode != 0:
            return Outcome(item_id, OutcomeKind.FAILURE, "Ghostty rejected the launch request")
        return Outcome(item_id, OutcomeKind.SUCCESS, opened)

    def _run(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return run_foreground_launcher(argv, self._launch_timeout, self._runner)

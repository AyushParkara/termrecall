# SPDX-License-Identifier: GPL-3.0-or-later

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from termrecall.model import Outcome, RestorationLevel, TerminalPlacement

# The subshell replaces itself with the external command and passes the approved
# tokens as argv. The wrapper survives and opens interactive Bash in the original
# directory when the command ends. Handling SIGINT keeps the wrapper alive when
# Ctrl-C stops the child. SIGHUP and SIGTERM still end the wrapper with the tab.
_COMMAND_WRAPPER = (
    'trap : INT; (exec -- "$@"); status=$?; '
    '[ "$status" -eq 0 ] || printf \'termrecall: command exited with status %s\\n\' "$status" >&2; '
    'exec bash -i'
)

_CAPTURE_STARTUP = Path(__file__).resolve().parents[1] / "data" / "bash" / "resume.bash"


def _native_agent(argv: tuple[str, ...]) -> str:
    """Identify the agent in the native resume forms TermRecall constructs."""
    if argv[0] in {"pi", "codex", "opencode", "hermes", "omp"}:
        return argv[0]
    if len(argv) >= 3 and argv[0] == "env":
        store_var = {"codex": "CODEX_HOME", "opencode": "XDG_DATA_HOME", "hermes": "HERMES_HOME"}.get(argv[2])
        if store_var and argv[1].startswith(store_var + "="):
            return argv[2]
    return ""


@dataclass(frozen=True, slots=True)
class AdapterCapabilities:
    tabs: bool
    directories: bool
    windows: bool
    panes: bool
    scrollback: bool
    command_launch: bool
    deterministic_grouping: bool


@dataclass(frozen=True, slots=True)
class LaunchItem:
    item_id: str
    cwd: Path
    approved_command: str | None
    native_argv: tuple[str, ...] | None = None
    placement: TerminalPlacement | None = None
    shell_kind: str | None = None
    title: str | None = None
    gnome_profile: str | None = None


def group_tabs(items: Sequence[LaunchItem], positions: Iterable[int]) -> tuple[tuple[int, ...], ...]:
    """Group launchable tabs by saved window, with one group for legacy records."""
    windows: dict[str | None, list[tuple[int, int]]] = {}
    for position in positions:
        placement = items[position].placement
        window_id = placement.window_id if placement else None
        tab_index = placement.tab_index if placement else position
        windows.setdefault(window_id, []).append((tab_index, position))
    return tuple(tuple(position for _, position in sorted(tabs)) for tabs in windows.values())


@dataclass(frozen=True, slots=True)
class LaunchAction:
    item_ids: Sequence[str]
    argv: Sequence[str]
    level: RestorationLevel
    warnings: Sequence[str]


@runtime_checkable
class TerminalAdapter(Protocol):
    def detect(self) -> bool: ...

    def capabilities(self) -> AdapterCapabilities: ...

    def plan(self, items: Sequence[LaunchItem]) -> Sequence[LaunchAction]: ...

    def execute(
        self, actions: Sequence[LaunchAction], attempt_id: str
    ) -> Sequence[Outcome]: ...


# ---------------------------------------------------------------------------
# Multi-tab grouping helpers
# ---------------------------------------------------------------------------

# Per-tab terminal options built by adapters.  ``--window-token`` and
# ``--tab-token`` are the argv tokens that begin a new window / tab for the
# terminal (e.g. ("--window",) for gnome/xfce4, () for kitty/ghostty which use
# a session file).  ``tab_options(item)`` returns the per-tab argv (working-dir
# + command) so a single grouped launch emits one window with N tabs.
import shlex


def _tab_argv_for(item: LaunchItem, *, wrapper: str, wrapper_args: tuple[str, ...]) -> tuple[str, ...]:
    """Build the per-tab argv fragment for one LaunchItem.

    Emits ``bash -c <wrapper> bash <cmd tokens>`` so the approved command runs
    directly via ``exec "$@"``.  Returns an empty tuple when the cwd is unusable
    (the adapter marks the item UNAVAILABLE instead).
    """
    if not item.cwd.is_absolute() or not item.cwd.is_dir():
        return ()
    argv: list[str] = []
    if item.approved_command is not None:
        argv += ("bash", "-c", wrapper, *wrapper_args, *shlex.split(item.approved_command))
    return tuple(argv)

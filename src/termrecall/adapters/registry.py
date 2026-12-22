# SPDX-License-Identifier: GPL-3.0-or-later

"""Multi-terminal adapter registry.

The registry is the single source of truth for which terminal emulators and
which desktop sessions TermRecall supports. Production code (state,
protocol, recovery, bridge, doctor, cli) imports ``SUPPORTED_ADAPTERS`` and
``SUPPORTED_DESKTOPS`` from here instead of hard-coding ``"gnome-terminal"``.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable, Mapping, Sequence

from termrecall.adapters.alacritty import AlacrittyAdapter
from termrecall.adapters.base import AdapterCapabilities, LaunchAction, LaunchItem, TerminalAdapter
from termrecall.model import Outcome
from termrecall.adapters.ghostty import GhosttyAdapter
from termrecall.adapters.gnome import GnomeTerminalAdapter
from termrecall.adapters.kitty import KittyAdapter
from termrecall.adapters.konsole import KonsoleAdapter
from termrecall.adapters.xfce4 import Xfce4TerminalAdapter

SUPPORTED_ADAPTERS = frozenset(
    {"gnome-terminal", "kitty", "ghostty", "xfce4-terminal", "konsole"}
)
HISTORY_ADAPTERS = SUPPORTED_ADAPTERS | {AlacrittyAdapter.name}
SUPPORTED_DESKTOPS = frozenset(
    {"X-Cinnamon", "Cinnamon", "GNOME", "ubuntu:GNOME", "XFCE", "KDE"}
)

Resolver = Callable[[str], str | None]

# Order matters for ``detect_adapter``: the first adapter whose ``detect()``
# succeeds wins. GNOME Terminal stays first to preserve V1 behavior on Linux
# Mint Cinnamon where both ``gnome-terminal`` and another emulator may exist.
_ADAPTER_FACTORIES: dict[str, Callable[..., TerminalAdapter]] = {
    "gnome-terminal": GnomeTerminalAdapter,
    "kitty": KittyAdapter,
    "ghostty": GhosttyAdapter,
    "xfce4-terminal": Xfce4TerminalAdapter,
    "konsole": KonsoleAdapter,
}
_DETECTION_ORDER = tuple(_ADAPTER_FACTORIES)


def create_adapter(name: str, which: Resolver = shutil.which) -> TerminalAdapter:
    """Return the adapter implementation for ``name``.

    Raises ``ValueError`` for any adapter not in ``SUPPORTED_ADAPTERS`` so that
    callers can surface the same ``"unsupported adapter"`` error everywhere.
    """
    if name not in _ADAPTER_FACTORIES:
        raise ValueError("unsupported adapter")
    return _ADAPTER_FACTORIES[name](which)


def detect_adapter(which: Resolver = shutil.which) -> str | None:
    """Return the first supported adapter name that is installed, else ``None``."""
    for name in _DETECTION_ORDER:
        if create_adapter(name, which).detect():
            return name
    return None


def create_history_adapter(name: str, which: Resolver = shutil.which) -> TerminalAdapter:
    """Return a terminal implementation for reviewed history launches."""
    if name == AlacrittyAdapter.name:
        return AlacrittyAdapter(which)
    return create_adapter(name, which)


def detect_history_adapter(which: Resolver = shutil.which, *, native_only: bool = False) -> str | None:
    """Select an installed history launcher that can handle the reviewed batch."""
    if native_only:
        for name in (*_DETECTION_ORDER, AlacrittyAdapter.name):
            adapter = create_history_adapter(name, which)
            if getattr(adapter, "supports_native_argv", False) and adapter.detect():
                return name
        return None
    name = detect_adapter(which)
    if name is None and AlacrittyAdapter(which).detect():
        return AlacrittyAdapter.name
    return name


def get_adapter_for_shell(
    adapter_name: str, which: Resolver = shutil.which
) -> TerminalAdapter:
    """Return the adapter for a shell's recorded adapter name.

    Equivalent to ``create_adapter``; named separately so call sites that build
    a recovery adapter from a persisted shell record read naturally.
    """
    return create_adapter(adapter_name, which)


class WorkspaceAdapter:
    """Route each selected workspace item to its recorded terminal."""

    name = "workspace"
    supports_native_argv = True

    def __init__(self, adapters_by_item: Mapping[str, TerminalAdapter]) -> None:
        self._adapters_by_item = dict(adapters_by_item)

    def detect(self) -> bool:
        return any(adapter.detect() for adapter in self._adapters_by_item.values())

    def capabilities(self) -> AdapterCapabilities:
        return AdapterCapabilities(False, True, False, False, False, True, False)

    def plan(self, items: Sequence[LaunchItem]) -> Sequence[LaunchAction]:
        groups: dict[TerminalAdapter, list[LaunchItem]] = {}
        for item in items:
            groups.setdefault(self._adapters_by_item[item.item_id], []).append(item)
        return tuple(action for adapter, group in groups.items() for action in adapter.plan(group))

    def execute(self, actions: Sequence[LaunchAction], attempt_id: str) -> Sequence[Outcome]:
        groups: dict[TerminalAdapter, list[LaunchAction]] = {}
        for action in actions:
            groups.setdefault(self._adapters_by_item[action.item_ids[0]], []).append(action)
        return tuple(outcome for adapter, group in groups.items() for outcome in adapter.execute(group, attempt_id))

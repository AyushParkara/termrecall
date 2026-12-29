# SPDX-License-Identifier: GPL-3.0-or-later
"""Review and select an existing tab on one pinned Yakuake connection."""

from __future__ import annotations

import os
import re
from contextlib import contextmanager
from dataclasses import dataclass

from termrecall.desktop_gi import load_gi
from termrecall.tabmeta import sanitize_title

_BUS = "org.freedesktop.DBus"
_BUS_PATH = "/org/freedesktop/DBus"
_SERVICE = "org.kde.yakuake"
_SESSIONS = "/yakuake/sessions"
_TABS = "/yakuake/tabs"
_ID = re.compile(r"[0-9]{1,10}")
_MAX_ID = 2**31 - 1
_MAX_TABS = 128


def _ids(value: str) -> tuple[int, ...]:
    words = value.split(",") if value else []
    if len(words) > _MAX_TABS or any(_ID.fullmatch(word) is None for word in words):
        raise RuntimeError("Yakuake returned an invalid session or terminal roster")
    ids = tuple(int(word) for word in words)
    if len(set(ids)) != len(ids) or any(item > _MAX_ID for item in ids):
        raise RuntimeError("Yakuake returned an invalid session or terminal roster")
    return ids


@dataclass(frozen=True, slots=True)
class YakuakeTab:
    session_id: int
    terminal_ids: tuple[int, ...]
    title: str | None


class Yakuake:
    def __init__(self, connection, gio, glib) -> None:
        self._connection = connection
        self._gio = gio
        self._glib = glib
        self.owner, = self._call(_BUS, _BUS_PATH, _BUS, "GetNameOwner", "(s)", (_SERVICE,), "(s)")
        if not self.owner.startswith(":"):
            raise RuntimeError("Yakuake has no unique D-Bus owner")
        uid, = self._call(_BUS, _BUS_PATH, _BUS, "GetConnectionUnixUser", "(s)", (self.owner,), "(u)")
        if uid != os.getuid():
            raise RuntimeError("Yakuake belongs to a different user")
        self.pid, = self._call(_BUS, _BUS_PATH, _BUS, "GetConnectionUnixProcessID", "(s)", (self.owner,), "(u)")

    def _call(self, owner, path, interface, method, signature, args, reply):
        try:
            result = self._connection.call_sync(
                owner, path, interface, method, self._glib.Variant(signature, args),
                self._glib.VariantType.new(reply), self._gio.DBusCallFlags.NO_AUTO_START, 500, None,
            )
        except self._glib.Error as exc:
            raise RuntimeError(f"Yakuake D-Bus call {method} failed: {exc.message}") from exc
        return result.unpack()

    def _session_ids(self) -> tuple[int, ...]:
        roster, = self._call(self.owner, _SESSIONS, _SERVICE, "sessionIdList", "()", (), "(s)")
        return _ids(roster)

    def _terminals(self, session_id: int) -> tuple[int, ...]:
        roster, = self._call(self.owner, _SESSIONS, _SERVICE, "terminalIdsForSessionId", "(i)", (session_id,), "(s)")
        return _ids(roster)

    def _tab(self, session_id: int) -> YakuakeTab:
        terminals = self._terminals(session_id)
        if not terminals:
            raise RuntimeError("The Yakuake tab has no live terminals")
        title, = self._call(self.owner, _TABS, _SERVICE, "tabTitle", "(i)", (session_id,), "(s)")
        return YakuakeTab(session_id, terminals, sanitize_title(title))

    def tabs(self) -> tuple[YakuakeTab, ...]:
        return tuple(self._tab(session_id) for session_id in sorted(self._session_ids()))

    def inspect(self, session_id: int) -> YakuakeTab:
        if not 0 <= session_id <= _MAX_ID or session_id not in self._session_ids():
            raise RuntimeError("The exact Yakuake tab is unavailable")
        return self._tab(session_id)

    def select(self, reviewed: YakuakeTab) -> None:
        session_id = reviewed.session_id
        if session_id not in self._session_ids() or self._terminals(session_id) != reviewed.terminal_ids:
            raise RuntimeError("The Yakuake tab changed during review")
        self._call(self.owner, _SESSIONS, _SERVICE, "raiseSession", "(i)", (session_id,), "()")
        active, = self._call(self.owner, _SESSIONS, _SERVICE, "activeSessionId", "()", (), "(i)")
        if active != session_id:
            raise RuntimeError("Yakuake did not confirm the selected tab")


@contextmanager
def connect_yakuake():
    address = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    if not address.startswith(("unix:path=", "unix:abstract=")) or ";" in address:
        raise RuntimeError("Yakuake requires a local Unix session bus address")
    gi = load_gi()
    gi.require_version("Gio", "2.0")
    from gi.repository import Gio, GLib

    # Keep a private connection across review and execution. Unique names are
    # stable within the reviewed bus, even if its address is later reused.
    flags = (Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION)
    try:
        connection = Gio.DBusConnection.new_for_address_sync(address, flags, None, None)
    except GLib.Error as exc:
        raise RuntimeError("Could not connect to the local Yakuake session bus") from exc
    connection.set_exit_on_close(False)
    try:
        yield Yakuake(connection, Gio, GLib)
    finally:
        if not connection.is_closed():
            try:
                connection.close_sync(None)
            except GLib.Error:
                pass

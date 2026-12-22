# SPDX-License-Identifier: GPL-3.0-or-later
"""Best-effort default shortcut for a fresh Cinnamon desktop install."""

import os
from pathlib import Path
import shlex

_PARENT = "org.cinnamon.desktop.keybindings"
_CUSTOM = _PARENT + ".custom-keybinding"
_BASE = "/org/cinnamon/desktop/keybindings/custom-keybindings/"
_KEY = "<Super><Shift>t"
_NAME = "TermRecall — Live terminals"


def install_default_shortcut(home: Path, config_home: Path, executable: Path) -> bool:
    desktops = os.environ.get("XDG_CURRENT_DESKTOP", "").casefold().split(":")
    if (not {"cinnamon", "x-cinnamon"}.intersection(desktops)
            or not os.environ.get("DBUS_SESSION_BUS_ADDRESS")
            or not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))):
        return False
    session_home = Path.home()
    session_config = Path(os.environ.get("XDG_CONFIG_HOME") or session_home / ".config")
    if home != session_home or config_home != session_config:
        return False

    from termrecall.gui import _load_toolkit

    gtk, _ = _load_toolkit()
    from gi.repository import Gio

    return _register(Gio, gtk.accelerator_parse, executable)


def _register(gio, parse_accelerator, executable: Path) -> bool:
    source = gio.SettingsSchemaSource.get_default()
    if source is None:
        return False
    parent_schema = source.lookup(_PARENT, True)
    custom_schema = source.lookup(_CUSTOM, True)
    if parent_schema is None or custom_schema is None:
        return False
    parent = gio.Settings.new_full(parent_schema, None, None)
    ids = parent.get_strv("custom-list")
    target = parse_accelerator(_KEY)

    def custom(key):
        return gio.Settings.new_full(custom_schema, None, _BASE + key + "/")

    def conflicts(bindings):
        return any(parse_accelerator(binding) == target for binding in bindings if binding)

    for key in ids:
        if not (key.startswith("custom") and key[6:].isascii() and key[6:].isdigit()):
            continue  # Cinnamon also uses a dummy entry to trigger reloads.
        item = custom(key)
        try:
            words = shlex.split(item.get_string("command"))
        except ValueError:
            words = []
        if (item.get_string("name") == _NAME
                or (len(words) >= 2 and words[0] in {str(executable), "termrecall"} and words[1] == "gui")
                or conflicts(item.get_strv("binding"))):
            return False

    for schema_id in (_PARENT, _PARENT + ".wm", _PARENT + ".media-keys",
                      "org.cinnamon.muffin.keybindings", "org.cinnamon.muffin.wayland.keybindings"):
        schema = source.lookup(schema_id, True)
        if schema is None:
            continue
        settings = gio.Settings.new_full(schema, None, None)
        for key in schema.list_keys():
            if key == "custom-list":
                continue
            value = settings.get_value(key)
            kind = value.get_type_string()
            if kind in {"as", "s"} and conflicts(value.unpack() if kind == "as" else [value.unpack()]):
                return False

    fields = {"name": _NAME, "command": shlex.join([str(executable), "gui", "--live"])}
    for index in range(len(ids) + 1024):
        key = f"custom{index}"
        if key in ids:
            continue
        item = custom(key)
        if any(item.get_user_value(field) is not None for field in (*fields, "binding")):
            continue  # Don't reuse inactive entries with user settings.
        if not parent.is_writable("custom-list") or not all(item.is_writable(f) for f in (*fields, "binding")):
            return False
        item.delay()
        if not all(item.set_string(field, value) for field, value in fields.items()):
            return False
        if not item.set_strv("binding", [_KEY]):
            return False
        if parent.get_strv("custom-list") != ids:
            return False  # Don't replace a list edited while we were preparing the entry.
        item.apply()
        if not parent.set_strv("custom-list", ids + [key]):
            return False
        gio.Settings.sync()
        return True
    return False
